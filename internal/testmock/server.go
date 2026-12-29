package testmock

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

const (
	defaultAPIKey = "islet_test_mock_key"
	defaultUserID = "00000000-0000-0000-0000-000000000099"
)

// CopiedRecord records a tar entry uploaded via POST /v1/sandboxes/{slug}/cp.
type CopiedRecord struct {
	QueryPath string
	EntryName string
	Mode      int64
	Content   []byte
}

// ExecHandler customizes POST /v1/sandboxes/{slug}/exec behavior for a test.
type ExecHandler func(slug string, req client.ExecRequest) (int, client.ExecResponse, error)

type vpcRecord struct {
	vpc   client.VPC
	rules []client.FirewallRule
	route []client.VPCRoute
	next  int // next host octet inside /24
}

type wsFileRecord struct {
	content []byte
	modTime time.Time
}

type workspaceRecord struct {
	ws    client.Workspace
	files map[string]wsFileRecord
}

type secretRecord struct {
	meta  client.Secret
	value string
}

// Server is a stateful in-memory httptest.Server implementing the subset of islet.sh
// public /v1 endpoints used by terraform-provider-islet.
type Server struct {
	httpServer *httptest.Server
	apiKey     string

	mu                 sync.Mutex
	nextID             int
	nextVPCOctet       int
	nextCreateStatuses []string
	vpcs               map[string]*vpcRecord // keyed by vpc ID
	sandboxes          map[string]*client.Sandbox
	workspaces         map[string]*workspaceRecord
	secrets            map[string]*secretRecord
	wakeCalls          map[string]int
	copiedFiles        map[string][]CopiedRecord
	execHandler        ExecHandler
}

// NewServer starts a stateful mock islet.sh API server and registers t.Cleanup(s.Close).
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		apiKey:       defaultAPIKey,
		nextID:       100,
		nextVPCOctet: 1,
		vpcs:         make(map[string]*vpcRecord),
		sandboxes:    make(map[string]*client.Sandbox),
		workspaces:   make(map[string]*workspaceRecord),
		secrets:      make(map[string]*secretRecord),
		wakeCalls:    make(map[string]int),
		copiedFiles:  make(map[string][]CopiedRecord),
	}

	now := time.Now().UTC()
	defID := "00000000-0000-0000-0000-000000000001"
	s.vpcs[defID] = &vpcRecord{
		vpc: client.VPC{
			ID:        defID,
			Name:      "default",
			IsDefault: true,
			CIDR:      "198.18.0.0/24",
			CreatedAt: now,
			UpdatedAt: now,
		},
		next: 2,
	}

	mux := http.NewServeMux()
	// VPCs
	mux.HandleFunc("POST /v1/vpcs", s.handleCreateVPC)
	mux.HandleFunc("GET /v1/vpcs", s.handleListVPCs)
	mux.HandleFunc("GET /v1/vpcs/{vpc}", s.handleGetVPC)
	mux.HandleFunc("DELETE /v1/vpcs/{vpc}", s.handleDeleteVPC)
	// Firewall rules
	mux.HandleFunc("GET /v1/vpcs/{vpc}/firewall-rules", s.handleListFirewallRules)
	mux.HandleFunc("POST /v1/vpcs/{vpc}/firewall-rules", s.handleCreateFirewallRule)
	mux.HandleFunc("PUT /v1/vpcs/{vpc}/firewall-rules/{rule_id}", s.handleUpdateFirewallRule)
	mux.HandleFunc("DELETE /v1/vpcs/{vpc}/firewall-rules/{rule_id}", s.handleDeleteFirewallRule)
	// VPC routes
	mux.HandleFunc("GET /v1/vpcs/{vpc}/routes", s.handleListVPCRoutes)
	mux.HandleFunc("POST /v1/vpcs/{vpc}/routes", s.handleCreateVPCRoute)
	mux.HandleFunc("PUT /v1/vpcs/{vpc}/routes/{route_id}", s.handleUpdateVPCRoute)
	mux.HandleFunc("DELETE /v1/vpcs/{vpc}/routes/{route_id}", s.handleDeleteVPCRoute)
	// Sandboxes
	mux.HandleFunc("POST /v1/sandboxes", s.handleCreateSandbox)
	mux.HandleFunc("GET /v1/sandboxes", s.handleListSandboxes)
	mux.HandleFunc("GET /v1/sandboxes/{slug}", s.handleGetSandbox)
	mux.HandleFunc("DELETE /v1/sandboxes/{slug}", s.handleDeleteSandbox)
	mux.HandleFunc("POST /v1/sandboxes/{slug}/wake", s.handleWakeSandbox)
	mux.HandleFunc("PUT /v1/sandboxes/{slug}/tags", s.handleUpdateSandboxTags)
	mux.HandleFunc("POST /v1/sandboxes/{slug}/ports", s.handleExposePort)
	mux.HandleFunc("DELETE /v1/sandboxes/{slug}/ports/{port}", s.handleUnexposePort)
	mux.HandleFunc("POST /v1/sandboxes/{slug}/secrets/{secret_id}", s.handleBindSecret)
	mux.HandleFunc("DELETE /v1/sandboxes/{slug}/secrets/{secret_id}", s.handleUnbindSecret)
	mux.HandleFunc("POST /v1/sandboxes/{slug}/exec", s.handleExecSandbox)
	mux.HandleFunc("POST /v1/sandboxes/{slug}/cp", s.handleCopyToSandbox)
	// Workspaces
	mux.HandleFunc("POST /v1/workspaces", s.handleCreateWorkspace)
	mux.HandleFunc("GET /v1/workspaces", s.handleListWorkspaces)
	mux.HandleFunc("GET /v1/workspaces/{id}", s.handleGetWorkspace)
	mux.HandleFunc("DELETE /v1/workspaces/{id}", s.handleDeleteWorkspace)
	mux.HandleFunc("GET /v1/workspaces/{id}/files", s.handleListWorkspaceFiles)
	mux.HandleFunc("PUT /v1/workspaces/{id}/files/upload", s.handleUploadWorkspaceFile)
	// Secrets
	mux.HandleFunc("POST /v1/secrets", s.handleCreateSecret)
	mux.HandleFunc("GET /v1/secrets", s.handleListSecrets)
	mux.HandleFunc("GET /v1/secrets/{id}", s.handleGetSecret)
	mux.HandleFunc("PATCH /v1/secrets/{id}", s.handleUpdateSecret)
	mux.HandleFunc("DELETE /v1/secrets/{id}", s.handleDeleteSecret)

	s.httpServer = httptest.NewServer(s.authMiddleware(mux))
	t.Cleanup(s.Close)
	return s
}

func (s *Server) URL() string    { return s.httpServer.URL }
func (s *Server) APIKey() string { return s.apiKey }
func (s *Server) Close()         { s.httpServer.Close() }

// --- Test-control hooks ---

func (s *Server) SetSandboxStatus(slug, status, failureReason, failureMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sb, ok := s.sandboxes[slug]; ok {
		sb.Status = status
		sb.FailureReason = failureReason
		sb.FailureMessage = failureMsg
		sb.UpdatedAt = time.Now().UTC()
	}
}

func (s *Server) SetNextCreateStatuses(statuses ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextCreateStatuses = append([]string(nil), statuses...)
}

func (s *Server) WakeCalls(slug string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wakeCalls[slug]
}

func (s *Server) SetExecHandler(fn ExecHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execHandler = fn
}

func (s *Server) DeleteWorkspaceFile(workspaceID, relPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ws, ok := s.workspaces[workspaceID]; ok {
		delete(ws.files, normalizeWorkspacePath(relPath))
	}
}

func (s *Server) CopiedFiles(slug string) []CopiedRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.copiedFiles[slug]
	out := make([]CopiedRecord, len(src))
	for i, r := range src {
		out[i] = CopiedRecord{
			QueryPath: r.QueryPath,
			EntryName: r.EntryName,
			Mode:      r.Mode,
			Content:   append([]byte(nil), r.Content...),
		}
	}
	return out
}

func (s *Server) DeleteVPCOutOfBand(nameOrID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec := s.findVPCLocked(nameOrID); rec != nil {
		delete(s.vpcs, rec.vpc.ID)
	}
}

func (s *Server) DeleteFirewallRuleOutOfBand(vpc, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(vpc)
	if rec == nil {
		return
	}
	rec.rules = slices.DeleteFunc(rec.rules, func(r client.FirewallRule) bool { return r.ID == id })
}

func (s *Server) DeleteVPCRouteOutOfBand(vpc, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(vpc)
	if rec == nil {
		return
	}
	rec.route = slices.DeleteFunc(rec.route, func(r client.VPCRoute) bool { return r.ID == id })
}

func (s *Server) DeleteSandboxOutOfBand(slug string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sandboxes, slug)
}

func (s *Server) DeleteWorkspaceOutOfBand(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.workspaces, id)
}

func (s *Server) DeleteSecretOutOfBand(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.secrets, id)
}

// --- Helpers ---

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.apiKey {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) newUUIDLocked(prefix string) string {
	s.nextID++
	return fmt.Sprintf("00000000-0000-0000-%s-%012d", prefix, s.nextID)
}

func (s *Server) findVPCLocked(nameOrID string) *vpcRecord {
	if nameOrID == "" {
		nameOrID = "default"
	}
	if rec, ok := s.vpcs[nameOrID]; ok {
		return rec
	}
	for _, rec := range s.vpcs {
		if rec.vpc.Name == nameOrID {
			return rec
		}
	}
	return nil
}

func (s *Server) findSandboxInVPCLocked(vpcID, slugOrID string) *client.Sandbox {
	if sb, ok := s.sandboxes[slugOrID]; ok && sb.VPCID == vpcID {
		return sb
	}
	for _, sb := range s.sandboxes {
		if sb.VPCID == vpcID && sb.ID == slugOrID {
			return sb
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, client.ErrorResponse{Code: code, Message: msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return false
	}
	return true
}

func cloneSandbox(sb *client.Sandbox) client.Sandbox {
	cp := *sb
	cp.Tags = append([]string{}, sb.Tags...)
	if sb.Tags == nil {
		cp.Tags = []string{}
	}
	cp.Cmd = append([]string(nil), sb.Cmd...)
	cp.Entrypoint = append([]string(nil), sb.Entrypoint...)
	if sb.Env != nil {
		cp.Env = make(map[string]string, len(sb.Env))
		for k, v := range sb.Env {
			cp.Env[k] = v
		}
	}
	cp.Workspaces = append([]client.WorkspaceAttachment(nil), sb.Workspaces...)
	cp.PortExposures = append([]client.PortExposure(nil), sb.PortExposures...)
	cp.SecretIDs = append([]string(nil), sb.SecretIDs...)
	return cp
}

func parsePortRanges(specs []string) ([]client.PortRange, error) {
	out := make([]client.PortRange, 0, len(specs))
	for _, raw := range specs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, fmt.Errorf("empty port spec")
		}
		if startStr, endStr, ok := strings.Cut(raw, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q", raw)
			}
			out = append(out, client.PortRange{Start: start, End: end})
			continue
		}
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", raw)
		}
		out = append(out, client.PortRange{Start: port, End: port})
	}
	return out, nil
}

func (s *Server) resolveEndpointLocked(vpcID string, in client.FirewallEndpointInput) (client.FirewallEndpoint, error) {
	// Empty endpoint defaults to owning VPC (self).
	if !in.Self && in.Tag == "" && in.Sandbox == "" && in.CIDR == "" && !in.Public {
		return client.FirewallEndpoint{Self: true}, nil
	}
	if in.Tag != "" && in.Sandbox == "" && in.CIDR == "" && !in.Public {
		return client.FirewallEndpoint{Self: true, Tag: in.Tag}, nil
	}
	if in.Sandbox != "" {
		sb := s.findSandboxInVPCLocked(vpcID, in.Sandbox)
		if sb == nil {
			return client.FirewallEndpoint{}, fmt.Errorf("sandbox %q not found in vpc", in.Sandbox)
		}
		return client.FirewallEndpoint{SandboxID: sb.ID, SandboxSlug: sb.Slug}, nil
	}
	if in.CIDR != "" {
		return client.FirewallEndpoint{CIDR: in.CIDR}, nil
	}
	if in.Public {
		return client.FirewallEndpoint{Public: true}, nil
	}
	return client.FirewallEndpoint{Self: in.Self}, nil
}

func (s *Server) buildFirewallRuleLocked(rec *vpcRecord, existingID string, in client.FirewallRuleInput, createdAt time.Time) (client.FirewallRule, error) {
	if in.Priority < 1 || in.Priority > 65535 {
		return client.FirewallRule{}, fmt.Errorf("priority must be between 1 and 65535")
	}
	if in.Action != "allow" && in.Action != "deny" {
		return client.FirewallRule{}, fmt.Errorf("action must be allow or deny")
	}
	src, err := s.resolveEndpointLocked(rec.vpc.ID, in.Source)
	if err != nil {
		return client.FirewallRule{}, err
	}
	dst, err := s.resolveEndpointLocked(rec.vpc.ID, in.Destination)
	if err != nil {
		return client.FirewallRule{}, err
	}
	proto := in.Protocol
	if proto == "" {
		proto = "any"
	}
	ports, err := parsePortRanges(in.Ports)
	if err != nil {
		return client.FirewallRule{}, err
	}
	id := existingID
	if id == "" {
		id = s.newUUIDLocked("0f01")
	}
	now := time.Now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	return client.FirewallRule{
		ID:          id,
		VPCID:       rec.vpc.ID,
		VPCName:     rec.vpc.Name,
		Name:        in.Name,
		Priority:    in.Priority,
		Action:      in.Action,
		Source:      src,
		Destination: dst,
		Protocol:    proto,
		Ports:       ports,
		CreatedAt:   createdAt,
		UpdatedAt:   now,
	}, nil
}

func (s *Server) buildRouteLocked(rec *vpcRecord, existingID string, in client.VPCRouteInput, createdAt time.Time) (client.VPCRoute, error) {
	if in.DestinationCIDR == "" {
		return client.VPCRoute{}, fmt.Errorf("destination_cidr is required")
	}
	sb := s.findSandboxInVPCLocked(rec.vpc.ID, in.NextHopSandbox)
	if sb == nil {
		return client.VPCRoute{}, fmt.Errorf("next_hop_sandbox %q not found in vpc", in.NextHopSandbox)
	}
	id := existingID
	if id == "" {
		id = s.newUUIDLocked("0e01")
	}
	tags := append([]string{}, in.SourceTags...)
	if tags == nil {
		tags = []string{}
	}
	now := time.Now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	return client.VPCRoute{
		ID:                 id,
		VPCID:              rec.vpc.ID,
		Name:               in.Name,
		DestinationCIDR:    in.DestinationCIDR,
		NextHopSandboxID:   sb.ID,
		NextHopSandboxSlug: sb.Slug,
		NextHopStatus:      sb.Status,
		SourceTags:         tags,
		CreatedAt:          createdAt,
		UpdatedAt:          now,
	}, nil
}

func normalizeWorkspacePath(p string) string {
	clean := path.Clean("/" + strings.TrimSpace(p))
	clean = strings.TrimPrefix(clean, "/")
	return clean
}

// --- VPC handlers ---

func (s *Server) handleCreateVPC(w http.ResponseWriter, r *http.Request) {
	var req client.CreateVPCRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findVPCLocked(req.Name) != nil {
		writeErr(w, http.StatusConflict, "already_exists", "vpc already exists")
		return
	}
	id := s.newUUIDLocked("0a01")
	octet := s.nextVPCOctet
	s.nextVPCOctet++
	now := time.Now().UTC()
	rec := &vpcRecord{
		vpc: client.VPC{
			ID:        id,
			Name:      req.Name,
			IsDefault: false,
			CIDR:      fmt.Sprintf("198.18.%d.0/24", octet),
			CreatedAt: now,
			UpdatedAt: now,
		},
		next: 2,
	}
	for _, fr := range req.FirewallRules {
		rule, err := s.buildFirewallRuleLocked(rec, "", fr, now)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		rec.rules = append(rec.rules, rule)
	}
	for _, rt := range req.Routes {
		route, err := s.buildRouteLocked(rec, "", rt, now)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		rec.route = append(rec.route, route)
	}
	s.vpcs[id] = rec
	writeJSON(w, http.StatusCreated, rec.vpc)
}

func (s *Server) handleListVPCs(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]client.VPC, 0, len(s.vpcs))
	for _, rec := range s.vpcs {
		out = append(out, rec.vpc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, client.VPCListResponse{VPCs: out})
}

func (s *Server) handleGetVPC(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	rules := append([]client.FirewallRule{}, rec.rules...)
	routes := append([]client.VPCRoute{}, rec.route...)
	sbs := make([]client.VPCSandbox, 0)
	for _, sb := range s.sandboxes {
		if sb.VPCID == rec.vpc.ID {
			tags := append([]string{}, sb.Tags...)
			sbs = append(sbs, client.VPCSandbox{
				ID: sb.ID, Slug: sb.Slug, Status: sb.Status, Mode: sb.Mode, InternalIP: sb.InternalIP, Tags: tags,
			})
		}
	}
	writeJSON(w, http.StatusOK, client.VPCDetail{
		ID: rec.vpc.ID, Name: rec.vpc.Name, IsDefault: rec.vpc.IsDefault,
		CIDR: rec.vpc.CIDR, IPv6CIDR: rec.vpc.IPv6CIDR,
		FirewallRules: rules, Routes: routes, Sandboxes: sbs,
		CreatedAt: rec.vpc.CreatedAt, UpdatedAt: rec.vpc.UpdatedAt,
	})
}

func (s *Server) handleDeleteVPC(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	if rec.vpc.IsDefault {
		writeErr(w, http.StatusBadRequest, "invalid_request", "cannot delete default vpc")
		return
	}
	for _, sb := range s.sandboxes {
		if sb.VPCID == rec.vpc.ID {
			writeErr(w, http.StatusConflict, "vpc_in_use", "vpc still has attached sandboxes")
			return
		}
	}
	delete(s.vpcs, rec.vpc.ID)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

// --- Firewall rule handlers ---

func (s *Server) handleListFirewallRules(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	rules := append([]client.FirewallRule{}, rec.rules...)
	writeJSON(w, http.StatusOK, client.FirewallRuleListResponse{FirewallRules: rules})
}

func (s *Server) handleCreateFirewallRule(w http.ResponseWriter, r *http.Request) {
	var in client.FirewallRuleInput
	if !decodeJSON(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	rule, err := s.buildFirewallRuleLocked(rec, "", in, time.Time{})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	rec.rules = append(rec.rules, rule)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateFirewallRule(w http.ResponseWriter, r *http.Request) {
	var in client.FirewallRuleInput
	if !decodeJSON(w, r, &in) {
		return
	}
	ruleID := r.PathValue("rule_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	for i, existing := range rec.rules {
		if existing.ID == ruleID {
			updated, err := s.buildFirewallRuleLocked(rec, ruleID, in, existing.CreatedAt)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			rec.rules[i] = updated
			writeJSON(w, http.StatusOK, updated)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "firewall rule not found")
}

func (s *Server) handleDeleteFirewallRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("rule_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	idx := slices.IndexFunc(rec.rules, func(rule client.FirewallRule) bool { return rule.ID == ruleID })
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "firewall rule not found")
		return
	}
	rec.rules = slices.Delete(rec.rules, idx, idx+1)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

// --- VPC route handlers ---

func (s *Server) handleListVPCRoutes(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	routes := append([]client.VPCRoute{}, rec.route...)
	writeJSON(w, http.StatusOK, client.VPCRouteListResponse{Routes: routes})
}

func (s *Server) handleCreateVPCRoute(w http.ResponseWriter, r *http.Request) {
	var in client.VPCRouteInput
	if !decodeJSON(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	route, err := s.buildRouteLocked(rec, "", in, time.Time{})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	rec.route = append(rec.route, route)
	writeJSON(w, http.StatusCreated, route)
}

func (s *Server) handleUpdateVPCRoute(w http.ResponseWriter, r *http.Request) {
	var in client.VPCRouteInput
	if !decodeJSON(w, r, &in) {
		return
	}
	routeID := r.PathValue("route_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	for i, existing := range rec.route {
		if existing.ID == routeID {
			updated, err := s.buildRouteLocked(rec, routeID, in, existing.CreatedAt)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			rec.route[i] = updated
			writeJSON(w, http.StatusOK, updated)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "route not found")
}

func (s *Server) handleDeleteVPCRoute(w http.ResponseWriter, r *http.Request) {
	routeID := r.PathValue("route_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.findVPCLocked(r.PathValue("vpc"))
	if rec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	idx := slices.IndexFunc(rec.route, func(rt client.VPCRoute) bool { return rt.ID == routeID })
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	rec.route = slices.Delete(rec.route, idx, idx+1)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

// --- Sandbox handlers ---

func (s *Server) handleCreateSandbox(w http.ResponseWriter, r *http.Request) {
	var req client.CreateSandboxRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vpcRec := s.findVPCLocked(req.VPC)
	if vpcRec == nil {
		writeErr(w, http.StatusNotFound, "not_found", "vpc not found")
		return
	}
	slug := req.Slug
	isCustom := slug != ""
	if slug == "" {
		s.nextID++
		slug = fmt.Sprintf("sb-%d", s.nextID)
	}
	if _, exists := s.sandboxes[slug]; exists {
		writeErr(w, http.StatusConflict, "already_exists", "sandbox slug already exists")
		return
	}
	var attachments []client.WorkspaceAttachment
	for _, wm := range req.Workspaces {
		wsRec, ok := s.workspaces[wm.WorkspaceID]
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
			return
		}
		mp := wm.MountPath
		if mp == "" {
			mp = "/workspace"
		}
		am := wm.AccessMode
		if am == "" {
			am = "rw"
		}
		attachments = append(attachments, client.WorkspaceAttachment{
			WorkspaceID: wsRec.ws.ID, Name: wsRec.ws.Name, MountPath: mp, AccessMode: am,
		})
	}
	for _, sid := range req.SecretIDs {
		if _, ok := s.secrets[sid]; !ok {
			writeErr(w, http.StatusNotFound, "not_found", "secret not found")
			return
		}
	}
	status := "running"
	if len(s.nextCreateStatuses) > 0 {
		status = s.nextCreateStatuses[0]
		s.nextCreateStatuses = s.nextCreateStatuses[1:]
	}
	mode := req.Mode
	if mode == "" {
		mode = "persistent"
	}
	tags := append([]string{}, req.Tags...)
	if tags == nil {
		tags = []string{}
	}
	ipPrefix := strings.TrimSuffix(vpcRec.vpc.CIDR, "0/24")
	ip := fmt.Sprintf("%s%d", ipPrefix, vpcRec.next)
	vpcRec.next++
	now := time.Now().UTC()
	sb := &client.Sandbox{
		ID:                    s.newUUIDLocked("0b01"),
		UserID:                defaultUserID,
		VPCID:                 vpcRec.vpc.ID,
		VPCName:               vpcRec.vpc.Name,
		Tags:                  tags,
		Slug:                  slug,
		IsCustomSlug:          isCustom,
		Mode:                  mode,
		AlwaysOn:              req.AlwaysOn,
		Status:                status,
		StateVersion:          1,
		BootEpoch:             1,
		OCIImage:              req.OCIImage,
		Cmd:                   append([]string(nil), req.Cmd...),
		Entrypoint:            append([]string(nil), req.Entrypoint...),
		Workdir:               req.Workdir,
		Env:                   req.Env,
		VCPU:                  req.VCPU,
		RAMMB:                 req.RAMMB,
		DiskMB:                req.DiskMB,
		BandwidthUpMbps:       req.BandwidthUpMbps,
		BandwidthDownMbps:     req.BandwidthDownMbps,
		NestedContainers:      req.NestedContainers,
		ContainerScratchMB:    req.ContainerScratchMB,
		WarmIdleTimeoutSec:    req.WarmIdleTimeoutSec,
		LastInboundActivityAt: now,
		InternalIP:            ip,
		Workspaces:            attachments,
		SecretIDs:             append([]string(nil), req.SecretIDs...),
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	s.sandboxes[slug] = sb
	writeJSON(w, http.StatusCreated, cloneSandbox(sb))
}

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := make([]client.Sandbox, 0, len(s.sandboxes))
	for _, sb := range s.sandboxes {
		list = append(list, cloneSandbox(sb))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })

	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			offset = n
		}
	}
	limit := len(list)
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if offset >= len(list) {
		list = []client.Sandbox{}
	} else {
		end := min(offset+limit, len(list))
		list = list[offset:end]
	}
	writeJSON(w, http.StatusOK, client.SandboxListResponse{Sandboxes: list})
}

func (s *Server) handleGetSandbox(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if len(s.nextCreateStatuses) > 0 {
		sb.Status = s.nextCreateStatuses[0]
		s.nextCreateStatuses = s.nextCreateStatuses[1:]
		sb.UpdatedAt = time.Now().UTC()
	}
	writeJSON(w, http.StatusOK, cloneSandbox(sb))
}

func (s *Server) handleDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slug := r.PathValue("slug")
	if _, ok := s.sandboxes[slug]; !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	delete(s.sandboxes, slug)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

func (s *Server) handleWakeSandbox(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slug := r.PathValue("slug")
	sb, ok := s.sandboxes[slug]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	s.wakeCalls[slug]++
	if sb.Status == "suspended" || sb.Status == "stopped" {
		sb.Status = "running"
		sb.BootEpoch++
		sb.StateVersion++
		sb.UpdatedAt = time.Now().UTC()
	}
	writeJSON(w, http.StatusOK, cloneSandbox(sb))
}

func (s *Server) handleUpdateSandboxTags(w http.ResponseWriter, r *http.Request) {
	var req client.UpdateSandboxTagsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	tags := append([]string{}, req.Tags...)
	if tags == nil {
		tags = []string{}
	}
	sb.Tags = tags
	sb.UpdatedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, cloneSandbox(sb))
}

func (s *Server) handleExposePort(w http.ResponseWriter, r *http.Request) {
	var req client.ExposePortRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "port must be between 1 and 65535")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if req.IsPrimary {
		for i := range sb.PortExposures {
			sb.PortExposures[i].IsPrimary = false
		}
	}
	exp := client.PortExposure{
		ID:        s.newUUIDLocked("0901"),
		SandboxID: sb.ID,
		Port:      req.Port,
		IsPrimary: req.IsPrimary,
		URL:       fmt.Sprintf("https://%d-%s.islet.run", req.Port, sb.Slug),
		CreatedAt: time.Now().UTC(),
	}
	if req.IsPrimary {
		exp.URL = fmt.Sprintf("https://%s.islet.run", sb.Slug)
	}
	replaced := false
	for i := range sb.PortExposures {
		if sb.PortExposures[i].Port == req.Port {
			exp.ID = sb.PortExposures[i].ID
			exp.CreatedAt = sb.PortExposures[i].CreatedAt
			sb.PortExposures[i] = exp
			replaced = true
			break
		}
	}
	if !replaced {
		sb.PortExposures = append(sb.PortExposures, exp)
	}
	writeJSON(w, http.StatusCreated, exp)
}

func (s *Server) handleUnexposePort(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "invalid port")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	idx := slices.IndexFunc(sb.PortExposures, func(p client.PortExposure) bool { return p.Port == port })
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "port exposure not found")
		return
	}
	sb.PortExposures = slices.Delete(sb.PortExposures, idx, idx+1)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

func (s *Server) handleBindSecret(w http.ResponseWriter, r *http.Request) {
	secretID := r.PathValue("secret_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if _, ok := s.secrets[secretID]; !ok {
		writeErr(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	if !slices.Contains(sb.SecretIDs, secretID) {
		sb.SecretIDs = append(sb.SecretIDs, secretID)
	}
	sb.UpdatedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, cloneSandbox(sb))
}

func (s *Server) handleUnbindSecret(w http.ResponseWriter, r *http.Request) {
	secretID := r.PathValue("secret_id")
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.sandboxes[r.PathValue("slug")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	idx := slices.Index(sb.SecretIDs, secretID)
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "not_found", "secret not bound to sandbox")
		return
	}
	sb.SecretIDs = slices.Delete(sb.SecretIDs, idx, idx+1)
	sb.UpdatedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

func (s *Server) handleExecSandbox(w http.ResponseWriter, r *http.Request) {
	var req client.ExecRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	slug := r.PathValue("slug")
	s.mu.Lock()
	sb, ok := s.sandboxes[slug]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if sb.Status != "running" {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "invalid_state", "action is not allowed in the sandbox's current state")
		return
	}
	handler := s.execHandler
	s.mu.Unlock()

	if handler == nil {
		writeJSON(w, http.StatusOK, client.ExecResponse{ExitCode: 0})
		return
	}
	status, resp, err := handler(slug, req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	if status >= 400 {
		code := "exec_failed"
		if status == http.StatusServiceUnavailable {
			code = "service_unavailable"
		}
		writeErr(w, status, code, resp.Stderr)
		return
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleCopyToSandbox(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	queryPath := r.URL.Query().Get("path")

	s.mu.Lock()
	sb, ok := s.sandboxes[slug]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if sb.Status != "running" {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "invalid_state", "action is not allowed in the sandbox's current state")
		return
	}
	s.mu.Unlock()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	tr := tar.NewReader(bytes.NewReader(body))
	var recs []CopiedRecord
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_tar", err.Error())
			return
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_tar", err.Error())
			return
		}
		recs = append(recs, CopiedRecord{
			QueryPath: queryPath,
			EntryName: hdr.Name,
			Mode:      hdr.Mode,
			Content:   data,
		})
	}

	s.mu.Lock()
	s.copiedFiles[slug] = append(s.copiedFiles[slug], recs...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Workspace handlers ---

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	var req client.CreateWorkspaceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.newUUIDLocked("0c01")
	now := time.Now().UTC()
	ws := client.Workspace{
		ID:                 id,
		Name:               req.Name,
		CapacityLimitBytes: 1 << 30,
		Usage:              &client.WorkspaceUsage{LimitBytes: 1 << 30, LimitInodes: 100000},
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	s.workspaces[id] = &workspaceRecord{ws: ws, files: make(map[string]wsFileRecord)}
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]client.Workspace, 0, len(s.workspaces))
	for _, rec := range s.workspaces {
		out = append(out, rec.ws)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, client.WorkspaceListResponse{Workspaces: out})
}

func (s *Server) handleGetWorkspace(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.workspaces[r.PathValue("id")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return
	}
	writeJSON(w, http.StatusOK, rec.ws)
}

func (s *Server) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.workspaces[id]; !ok {
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return
	}
	for _, sb := range s.sandboxes {
		for _, att := range sb.Workspaces {
			if att.WorkspaceID == id {
				writeErr(w, http.StatusConflict, "workspace_in_use", "workspace is attached to a sandbox")
				return
			}
		}
	}
	delete(s.workspaces, id)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

func (s *Server) handleListWorkspaceFiles(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dir := normalizeWorkspacePath(r.URL.Query().Get("path"))
	s.mu.Lock()
	rec, ok := s.workspaces[id]
	if !ok {
		s.mu.Unlock()
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return
	}

	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	byName := make(map[string]client.FileEntry)
	for fp, f := range rec.files {
		if !strings.HasPrefix(fp, prefix) {
			continue
		}
		rest := strings.TrimPrefix(fp, prefix)
		if rest == "" {
			continue
		}
		if sub, _, isDir := strings.Cut(rest, "/"); isDir {
			if _, exists := byName[sub]; !exists {
				full := path.Join(dir, sub)
				byName[sub] = client.FileEntry{
					Name: sub, Path: "/" + full, Type: "dir", Mode: "0755", ModTime: f.modTime,
				}
			}
			continue
		}
		byName[rest] = client.FileEntry{
			Name: rest, Path: "/" + fp, Type: "file", Size: int64(len(f.content)), Mode: "0644", ModTime: f.modTime,
		}
	}
	s.mu.Unlock()

	entries := make([]client.FileEntry, 0, len(byName))
	for _, e := range byName {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	start := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		if n, err := strconv.Atoi(c); err == nil && n > 0 {
			start = n
		}
	}
	limit := len(entries)
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}
	nextCursor := ""
	if start >= len(entries) {
		entries = []client.FileEntry{}
	} else {
		end := start + limit
		if end < len(entries) {
			nextCursor = strconv.Itoa(end)
		} else {
			end = len(entries)
		}
		entries = entries[start:end]
	}
	writeJSON(w, http.StatusOK, client.FileListResponse{Entries: entries, NextCursor: nextCursor})
}

func (s *Server) handleUploadWorkspaceFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	relPath := normalizeWorkspacePath(r.URL.Query().Get("path"))
	if relPath == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "path is required")
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.workspaces[id]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return
	}
	rec.files[relPath] = wsFileRecord{content: data, modTime: time.Now().UTC()}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Secret handlers ---

func (s *Server) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	var req client.CreateSecretRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" || req.Value == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "name and value are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.newUUIDLocked("0d01")
	now := time.Now().UTC()
	sec := client.Secret{
		ID:            id,
		Name:          req.Name,
		SecretVersion: 1,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	s.secrets[id] = &secretRecord{meta: sec, value: req.Value}
	writeJSON(w, http.StatusCreated, sec)
}

func (s *Server) handleListSecrets(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]client.Secret, 0, len(s.secrets))
	for _, rec := range s.secrets {
		out = append(out, rec.meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, client.SecretListResponse{Secrets: out})
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.secrets[r.PathValue("id")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	writeJSON(w, http.StatusOK, rec.meta)
}

func (s *Server) handleUpdateSecret(w http.ResponseWriter, r *http.Request) {
	var req client.UpdateSecretRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Value == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "value is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.secrets[r.PathValue("id")]
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	rec.value = req.Value
	rec.meta.SecretVersion++
	rec.meta.UpdatedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, rec.meta)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[id]; !ok {
		writeErr(w, http.StatusNotFound, "not_found", "secret not found")
		return
	}
	for _, sb := range s.sandboxes {
		if slices.Contains(sb.SecretIDs, id) {
			writeErr(w, http.StatusConflict, "secret_in_use", "secret is bound to a sandbox")
			return
		}
	}
	delete(s.secrets, id)
	writeJSON(w, http.StatusOK, client.DeletedResponse{Deleted: true})
}

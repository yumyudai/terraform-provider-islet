package client

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout    = 120 * time.Second
	execHTTPTimeoutBuffer = 30 * time.Second
	maxExecHTTPTimeout    = 24 * time.Hour
	maxResponseBytes      = 16 << 20 // 16 MiB cap on JSON response bodies
	maxErrorBytes         = 1 << 20  // 1 MiB cap on error response bodies
	defaultPageLimit      = 100
)

// Client is a stdlib net/http client for the islet.sh public /v1 REST API.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// New constructs a Client targeting baseURL using Bearer apiKey.
// When caCertPath is non-empty, its PEM certificates are appended to the system root pool.
func New(baseURL, apiKey, caCertPath string) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	apiKey = strings.TrimSpace(apiKey)
	caCertPath = strings.TrimSpace(caCertPath)

	if baseURL == "" {
		return nil, fmt.Errorf("islet endpoint URL must not be empty")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid islet endpoint URL: %w", scrubError(err, apiKey))
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("islet endpoint URL must use http or https with a host")
	}
	if apiKey == "" {
		return nil, fmt.Errorf("islet API key must not be empty")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caCertPath != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("CA certificate %q contains no valid PEM certificates", caCertPath)
		}
		transport.TLSClientConfig = &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}
	}

	httpClient := &http.Client{
		Timeout:   0,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if len(via) > 0 && (req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}

	return &Client{
		baseURL:    baseURL,
		apiKey:     apiKey,
		httpClient: httpClient,
	}, nil
}

type endpointSpec struct {
	method         string
	path           string
	queryParams    []string
	reqSchema      string
	reqType        reflect.Type
	respSchema     string
	respType       reflect.Type
	reqContentType string
}

// clientEndpoints returns the canonical OpenAPI mapping for every endpoint used by Client.
func clientEndpoints() []endpointSpec {
	return []endpointSpec{
		// VPCs
		{method: http.MethodPost, path: "/v1/vpcs", reqSchema: "CreateVPCRequest", reqType: reflect.TypeOf(CreateVPCRequest{}), respSchema: "VPC", respType: reflect.TypeOf(VPC{})},
		{method: http.MethodGet, path: "/v1/vpcs/{vpc}", respSchema: "VPCDetail", respType: reflect.TypeOf(VPCDetail{})},
		{method: http.MethodGet, path: "/v1/vpcs", respSchema: "VPCListResponse", respType: reflect.TypeOf(VPCListResponse{})},
		{method: http.MethodDelete, path: "/v1/vpcs/{vpc}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		// Firewall rules
		{method: http.MethodGet, path: "/v1/vpcs/{vpc}/firewall-rules", respSchema: "FirewallRuleListResponse", respType: reflect.TypeOf(FirewallRuleListResponse{})},
		{method: http.MethodPost, path: "/v1/vpcs/{vpc}/firewall-rules", reqSchema: "FirewallRuleInput", reqType: reflect.TypeOf(FirewallRuleInput{}), respSchema: "FirewallRule", respType: reflect.TypeOf(FirewallRule{})},
		{method: http.MethodPut, path: "/v1/vpcs/{vpc}/firewall-rules/{rule_id}", reqSchema: "FirewallRuleInput", reqType: reflect.TypeOf(FirewallRuleInput{}), respSchema: "FirewallRule", respType: reflect.TypeOf(FirewallRule{})},
		{method: http.MethodDelete, path: "/v1/vpcs/{vpc}/firewall-rules/{rule_id}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		// VPC routes
		{method: http.MethodGet, path: "/v1/vpcs/{vpc}/routes", respSchema: "VPCRouteListResponse", respType: reflect.TypeOf(VPCRouteListResponse{})},
		{method: http.MethodPost, path: "/v1/vpcs/{vpc}/routes", reqSchema: "VPCRouteInput", reqType: reflect.TypeOf(VPCRouteInput{}), respSchema: "VPCRoute", respType: reflect.TypeOf(VPCRoute{})},
		{method: http.MethodPut, path: "/v1/vpcs/{vpc}/routes/{route_id}", reqSchema: "VPCRouteInput", reqType: reflect.TypeOf(VPCRouteInput{}), respSchema: "VPCRoute", respType: reflect.TypeOf(VPCRoute{})},
		{method: http.MethodDelete, path: "/v1/vpcs/{vpc}/routes/{route_id}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		// Sandboxes
		{method: http.MethodPost, path: "/v1/sandboxes", reqSchema: "CreateSandboxRequest", reqType: reflect.TypeOf(CreateSandboxRequest{}), respSchema: "Sandbox", respType: reflect.TypeOf(Sandbox{})},
		{method: http.MethodGet, path: "/v1/sandboxes/{slug}", respSchema: "Sandbox", respType: reflect.TypeOf(Sandbox{})},
		{method: http.MethodGet, path: "/v1/sandboxes", queryParams: []string{"limit", "offset"}, respSchema: "SandboxListResponse", respType: reflect.TypeOf(SandboxListResponse{})},
		{method: http.MethodDelete, path: "/v1/sandboxes/{slug}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		{method: http.MethodPost, path: "/v1/sandboxes/{slug}/wake", respSchema: "Sandbox", respType: reflect.TypeOf(Sandbox{})},
		{method: http.MethodPut, path: "/v1/sandboxes/{slug}/tags", reqSchema: "UpdateSandboxTagsRequest", reqType: reflect.TypeOf(UpdateSandboxTagsRequest{}), respSchema: "Sandbox", respType: reflect.TypeOf(Sandbox{})},
		{method: http.MethodPost, path: "/v1/sandboxes/{slug}/ports", reqSchema: "ExposePortRequest", reqType: reflect.TypeOf(ExposePortRequest{}), respSchema: "PortExposure", respType: reflect.TypeOf(PortExposure{})},
		{method: http.MethodDelete, path: "/v1/sandboxes/{slug}/ports/{port}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		{method: http.MethodPost, path: "/v1/sandboxes/{slug}/secrets/{secret_id}", respSchema: "Sandbox", respType: reflect.TypeOf(Sandbox{})},
		{method: http.MethodDelete, path: "/v1/sandboxes/{slug}/secrets/{secret_id}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		// Workspaces
		{method: http.MethodPost, path: "/v1/workspaces", reqSchema: "CreateWorkspaceRequest", reqType: reflect.TypeOf(CreateWorkspaceRequest{}), respSchema: "Workspace", respType: reflect.TypeOf(Workspace{})},
		{method: http.MethodGet, path: "/v1/workspaces/{id}", respSchema: "Workspace", respType: reflect.TypeOf(Workspace{})},
		{method: http.MethodGet, path: "/v1/workspaces", respSchema: "WorkspaceListResponse", respType: reflect.TypeOf(WorkspaceListResponse{})},
		{method: http.MethodDelete, path: "/v1/workspaces/{id}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		{method: http.MethodGet, path: "/v1/workspaces/{id}/files", queryParams: []string{"path", "cursor", "limit"}, respSchema: "FileListResponse", respType: reflect.TypeOf(FileListResponse{})},
		{method: http.MethodPut, path: "/v1/workspaces/{id}/files/upload", queryParams: []string{"path"}, reqContentType: "application/octet-stream"},
		// Secrets
		{method: http.MethodPost, path: "/v1/secrets", reqSchema: "CreateSecretRequest", reqType: reflect.TypeOf(CreateSecretRequest{}), respSchema: "Secret", respType: reflect.TypeOf(Secret{})},
		{method: http.MethodGet, path: "/v1/secrets/{id}", respSchema: "Secret", respType: reflect.TypeOf(Secret{})},
		{method: http.MethodGet, path: "/v1/secrets", respSchema: "SecretListResponse", respType: reflect.TypeOf(SecretListResponse{})},
		{method: http.MethodPatch, path: "/v1/secrets/{id}", reqSchema: "UpdateSecretRequest", reqType: reflect.TypeOf(UpdateSecretRequest{}), respSchema: "Secret", respType: reflect.TypeOf(Secret{})},
		{method: http.MethodDelete, path: "/v1/secrets/{id}", respSchema: "DeletedResponse", respType: reflect.TypeOf(DeletedResponse{})},
		// Exec & Copy
		{method: http.MethodPost, path: "/v1/sandboxes/{slug}/exec", reqSchema: "ExecRequest", reqType: reflect.TypeOf(ExecRequest{}), respSchema: "ExecResponse", respType: reflect.TypeOf(ExecResponse{})},
		{method: http.MethodPost, path: "/v1/sandboxes/{slug}/cp", queryParams: []string{"path"}, reqContentType: "application/x-tar"},
	}
}

func execHTTPTimeout(timeoutMS int64) time.Duration {
	if timeoutMS <= 0 {
		return defaultHTTPTimeout
	}
	maxMS := (int64(maxExecHTTPTimeout) - int64(execHTTPTimeoutBuffer)) / int64(time.Millisecond)
	if timeoutMS >= maxMS {
		return maxExecHTTPTimeout
	}
	d := time.Duration(timeoutMS)*time.Millisecond + execHTTPTimeoutBuffer
	if d < defaultHTTPTimeout {
		return defaultHTTPTimeout
	}
	return d
}

func (c *Client) doJSON(ctx context.Context, method, reqPath string, query url.Values, in, out any) error {
	return c.doJSONWithTimeout(ctx, defaultHTTPTimeout, method, reqPath, query, in, out)
}

func (c *Client) doJSONWithTimeout(ctx context.Context, timeout time.Duration, method, reqPath string, query url.Values, in, out any) error {
	var body io.Reader
	contentType := ""
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return scrubError(fmt.Errorf("marshal request body: %w", err), c.apiKey)
		}
		body = bytes.NewReader(raw)
		contentType = "application/json"
	}
	return c.doRaw(ctx, timeout, method, reqPath, query, body, contentType, out)
}

func (c *Client) doRaw(ctx context.Context, timeout time.Duration, method, reqPath string, query url.Values, body io.Reader, contentType string, out any) error {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := c.baseURL + reqPath
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return scrubError(fmt.Errorf("build request: %w", err), c.apiKey)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return scrubError(err, c.apiKey)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.parseAPIError(resp)
	}

	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBytes))
		return nil
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return scrubError(fmt.Errorf("read response body: %w", err), c.apiKey)
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBytes, out); err != nil {
		return scrubError(fmt.Errorf("decode response body: %w", err), c.apiKey)
	}
	return nil
}

func (c *Client) parseAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
	apiErr := &APIError{Status: resp.StatusCode}
	if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			apiErr.RetryAfter = secs
		}
	}
	var parsed ErrorResponse
	if err := json.Unmarshal(raw, &parsed); err == nil && (parsed.Code != "" || parsed.Message != "") {
		apiErr.Code = parsed.Code
		apiErr.Message = parsed.Message
		apiErr.Suggestions = parsed.Suggestions
	} else {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		apiErr.Message = msg
	}
	return scrubAPIError(apiErr, c.apiKey)
}

// --- VPCs ---

func (c *Client) CreateVPC(ctx context.Context, req CreateVPCRequest) (*VPC, error) {
	var out VPC
	if err := c.doJSON(ctx, http.MethodPost, "/v1/vpcs", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetVPC(ctx context.Context, vpc string) (*VPCDetail, error) {
	var out VPCDetail
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vpcs/"+url.PathEscape(vpc), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListVPCs(ctx context.Context) ([]VPC, error) {
	var out VPCListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vpcs", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.VPCs, nil
}

func (c *Client) DeleteVPC(ctx context.Context, vpc string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/vpcs/"+url.PathEscape(vpc), nil, nil, nil)
}

// --- Firewall rules ---

func (c *Client) ListFirewallRules(ctx context.Context, vpc string) ([]FirewallRule, error) {
	var out FirewallRuleListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vpcs/"+url.PathEscape(vpc)+"/firewall-rules", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.FirewallRules, nil
}

func (c *Client) CreateFirewallRule(ctx context.Context, vpc string, req FirewallRuleInput) (*FirewallRule, error) {
	var out FirewallRule
	if err := c.doJSON(ctx, http.MethodPost, "/v1/vpcs/"+url.PathEscape(vpc)+"/firewall-rules", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateFirewallRule(ctx context.Context, vpc, ruleID string, req FirewallRuleInput) (*FirewallRule, error) {
	var out FirewallRule
	p := "/v1/vpcs/" + url.PathEscape(vpc) + "/firewall-rules/" + url.PathEscape(ruleID)
	if err := c.doJSON(ctx, http.MethodPut, p, nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteFirewallRule(ctx context.Context, vpc, ruleID string) error {
	p := "/v1/vpcs/" + url.PathEscape(vpc) + "/firewall-rules/" + url.PathEscape(ruleID)
	return c.doJSON(ctx, http.MethodDelete, p, nil, nil, nil)
}

// --- VPC routes ---

func (c *Client) ListVPCRoutes(ctx context.Context, vpc string) ([]VPCRoute, error) {
	var out VPCRouteListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/vpcs/"+url.PathEscape(vpc)+"/routes", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Routes, nil
}

func (c *Client) CreateVPCRoute(ctx context.Context, vpc string, req VPCRouteInput) (*VPCRoute, error) {
	var out VPCRoute
	if err := c.doJSON(ctx, http.MethodPost, "/v1/vpcs/"+url.PathEscape(vpc)+"/routes", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateVPCRoute(ctx context.Context, vpc, routeID string, req VPCRouteInput) (*VPCRoute, error) {
	var out VPCRoute
	p := "/v1/vpcs/" + url.PathEscape(vpc) + "/routes/" + url.PathEscape(routeID)
	if err := c.doJSON(ctx, http.MethodPut, p, nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteVPCRoute(ctx context.Context, vpc, routeID string) error {
	p := "/v1/vpcs/" + url.PathEscape(vpc) + "/routes/" + url.PathEscape(routeID)
	return c.doJSON(ctx, http.MethodDelete, p, nil, nil, nil)
}

// --- Sandboxes ---

func (c *Client) CreateSandbox(ctx context.Context, req CreateSandboxRequest) (*Sandbox, error) {
	var out Sandbox
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sandboxes", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetSandbox(ctx context.Context, slug string) (*Sandbox, error) {
	var out Sandbox
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(slug), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListSandboxes(ctx context.Context) ([]Sandbox, error) {
	var all []Sandbox
	for offset := 0; ; offset += defaultPageLimit {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(defaultPageLimit))
		q.Set("offset", strconv.Itoa(offset))
		var page SandboxListResponse
		if err := c.doJSON(ctx, http.MethodGet, "/v1/sandboxes", q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Sandboxes...)
		if len(page.Sandboxes) < defaultPageLimit {
			break
		}
	}
	return all, nil
}

func (c *Client) DeleteSandbox(ctx context.Context, slug string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/sandboxes/"+url.PathEscape(slug), nil, nil, nil)
}

func (c *Client) WakeSandbox(ctx context.Context, slug string) (*Sandbox, error) {
	var out Sandbox
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/wake"
	if err := c.doJSON(ctx, http.MethodPost, p, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateSandboxTags(ctx context.Context, slug string, tags []string) (*Sandbox, error) {
	if tags == nil {
		tags = []string{}
	}
	var out Sandbox
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/tags"
	if err := c.doJSON(ctx, http.MethodPut, p, nil, UpdateSandboxTagsRequest{Tags: tags}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ExposePort(ctx context.Context, slug string, port int, isPrimary bool) (*PortExposure, error) {
	var out PortExposure
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/ports"
	if err := c.doJSON(ctx, http.MethodPost, p, nil, ExposePortRequest{Port: port, IsPrimary: isPrimary}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UnexposePort(ctx context.Context, slug string, port int) error {
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/ports/" + strconv.Itoa(port)
	return c.doJSON(ctx, http.MethodDelete, p, nil, nil, nil)
}

func (c *Client) BindSecret(ctx context.Context, slug, secretID string) (*Sandbox, error) {
	var out Sandbox
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/secrets/" + url.PathEscape(secretID)
	if err := c.doJSON(ctx, http.MethodPost, p, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UnbindSecret(ctx context.Context, slug, secretID string) error {
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/secrets/" + url.PathEscape(secretID)
	return c.doJSON(ctx, http.MethodDelete, p, nil, nil, nil)
}

// --- Workspaces ---

func (c *Client) CreateWorkspace(ctx context.Context, name string) (*Workspace, error) {
	var out Workspace
	if err := c.doJSON(ctx, http.MethodPost, "/v1/workspaces", nil, CreateWorkspaceRequest{Name: name}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetWorkspace(ctx context.Context, id string) (*Workspace, error) {
	var out Workspace
	if err := c.doJSON(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(id), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListWorkspaces(ctx context.Context) ([]Workspace, error) {
	var out WorkspaceListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/workspaces", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Workspaces, nil
}

func (c *Client) DeleteWorkspace(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/workspaces/"+url.PathEscape(id), nil, nil, nil)
}

func (c *Client) ListWorkspaceFiles(ctx context.Context, workspaceID, relPath string) ([]FileEntry, error) {
	var all []FileEntry
	cursor := ""
	p := "/v1/workspaces/" + url.PathEscape(workspaceID) + "/files"
	for {
		q := url.Values{}
		if relPath != "" {
			q.Set("path", relPath)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		q.Set("limit", strconv.Itoa(defaultPageLimit))
		var page FileListResponse
		if err := c.doJSON(ctx, http.MethodGet, p, q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Entries...)
		if page.NextCursor == "" || page.NextCursor == cursor {
			break
		}
		cursor = page.NextCursor
	}
	return all, nil
}

func (c *Client) UploadWorkspaceFile(ctx context.Context, workspaceID, relPath string, content []byte) error {
	q := url.Values{}
	q.Set("path", relPath)
	p := "/v1/workspaces/" + url.PathEscape(workspaceID) + "/files/upload"
	return c.doRaw(ctx, defaultHTTPTimeout, http.MethodPut, p, q, bytes.NewReader(content), "application/octet-stream", nil)
}

// --- Secrets ---

func (c *Client) CreateSecret(ctx context.Context, name, value string) (*Secret, error) {
	var out Secret
	if err := c.doJSON(ctx, http.MethodPost, "/v1/secrets", nil, CreateSecretRequest{Name: name, Value: value}, &out); err != nil {
		return nil, scrubError(err, value)
	}
	return &out, nil
}

func (c *Client) GetSecret(ctx context.Context, id string) (*Secret, error) {
	var out Secret
	if err := c.doJSON(ctx, http.MethodGet, "/v1/secrets/"+url.PathEscape(id), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListSecrets(ctx context.Context) ([]Secret, error) {
	var out SecretListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/secrets", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Secrets, nil
}

func (c *Client) UpdateSecret(ctx context.Context, id, value string) (*Secret, error) {
	var out Secret
	p := "/v1/secrets/" + url.PathEscape(id)
	if err := c.doJSON(ctx, http.MethodPatch, p, nil, UpdateSecretRequest{Value: value}, &out); err != nil {
		return nil, scrubError(err, value)
	}
	return &out, nil
}

func (c *Client) DeleteSecret(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/secrets/"+url.PathEscape(id), nil, nil, nil)
}

// --- Exec & Copy ---

func (c *Client) ExecSandbox(ctx context.Context, slug string, req ExecRequest) (*ExecResponse, error) {
	var out ExecResponse
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/exec"
	if err := c.doJSONWithTimeout(ctx, execHTTPTimeout(req.TimeoutMS), http.MethodPost, p, nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CopyFileToSandbox uploads a single file into a running sandbox via POST /v1/sandboxes/{slug}/cp.
// absDstPath must be an absolute, non-root, non-directory path without '..' segments or NUL bytes.
// It is split into parent directory (?path=<dir>) and base filename inside a single POSIX USTAR tar entry.
func (c *Client) CopyFileToSandbox(ctx context.Context, slug, absDstPath string, content []byte, mode int64) error {
	if absDstPath == "" || strings.ContainsRune(absDstPath, 0) {
		return fmt.Errorf("destination path %q is invalid", absDstPath)
	}
	if !strings.HasPrefix(absDstPath, "/") {
		return fmt.Errorf("destination path %q must be absolute", absDstPath)
	}
	if strings.HasSuffix(absDstPath, "/") {
		return fmt.Errorf("destination path %q must not end with '/'", absDstPath)
	}
	for _, seg := range strings.Split(absDstPath, "/") {
		if seg == ".." {
			return fmt.Errorf("destination path %q must not contain '..'", absDstPath)
		}
	}
	clean := path.Clean(absDstPath)
	if clean == "/" || clean == "." {
		return fmt.Errorf("destination path %q must point to a file", absDstPath)
	}
	dir := path.Dir(clean)
	base := path.Base(clean)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{
		Name:     base,
		Typeflag: tar.TypeReg,
		Mode:     mode,
		Size:     int64(len(content)),
		Format:   tar.FormatUSTAR,
		ModTime:  time.Now().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header: %w", err)
	}
	if _, err := tw.Write(content); err != nil {
		return fmt.Errorf("write tar content: %w", err)
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("close tar writer: %w", err)
	}

	q := url.Values{}
	q.Set("path", dir)
	p := "/v1/sandboxes/" + url.PathEscape(slug) + "/cp"
	return c.doRaw(ctx, defaultHTTPTimeout, http.MethodPost, p, q, bytes.NewReader(buf.Bytes()), "application/x-tar", nil)
}

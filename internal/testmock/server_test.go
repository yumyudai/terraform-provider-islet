package testmock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

func TestMockServerCRUDWakeExecCopyFilesAndDrift(t *testing.T) {
	srv := NewServer(t)
	c, err := client.New(srv.URL(), srv.APIKey(), "")
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ctx := context.Background()

	// Pre-seeded default VPC exists.
	vpcs, err := c.ListVPCs(ctx)
	if err != nil || len(vpcs) != 1 || !vpcs[0].IsDefault || vpcs[0].Name != "default" {
		t.Fatalf("unexpected initial vpcs: %+v err=%v", vpcs, err)
	}

	// VPC create/get/list/delete.
	vpc, err := c.CreateVPC(ctx, client.CreateVPCRequest{Name: "dev"})
	if err != nil {
		t.Fatalf("CreateVPC: %v", err)
	}
	detail, err := c.GetVPC(ctx, vpc.ID)
	if err != nil || detail.Name != "dev" {
		t.Fatalf("GetVPC: %+v err=%v", detail, err)
	}

	// Workspace + files upload/list/delete hook.
	ws, err := c.CreateWorkspace(ctx, "data")
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if err := c.UploadWorkspaceFile(ctx, ws.ID, "configs/app.yaml", []byte("k: v")); err != nil {
		t.Fatalf("UploadWorkspaceFile: %v", err)
	}
	rootFiles, err := c.ListWorkspaceFiles(ctx, ws.ID, "")
	if err != nil || len(rootFiles) != 1 || rootFiles[0].Name != "configs" || rootFiles[0].Type != "dir" {
		t.Fatalf("unexpected root workspace entries: %+v err=%v", rootFiles, err)
	}
	subFiles, err := c.ListWorkspaceFiles(ctx, ws.ID, "/configs")
	if err != nil || len(subFiles) != 1 || subFiles[0].Name != "app.yaml" || subFiles[0].Size != 4 {
		t.Fatalf("unexpected sub workspace entries: %+v err=%v", subFiles, err)
	}
	srv.DeleteWorkspaceFile(ws.ID, "/configs/app.yaml")
	subFiles, err = c.ListWorkspaceFiles(ctx, ws.ID, "/configs")
	if err != nil || len(subFiles) != 0 {
		t.Fatalf("expected file deleted out-of-band: %+v err=%v", subFiles, err)
	}

	// Secret write-only + version bump on PATCH.
	sec, err := c.CreateSecret(ctx, "DB_PASS", "super-secret-value")
	if err != nil || sec.SecretVersion != 1 {
		t.Fatalf("CreateSecret: %+v err=%v", sec, err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL()+"/v1/secrets/"+sec.ID, nil)
	req.Header.Set("Authorization", "Bearer "+srv.APIKey())
	rawResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("raw get secret: %v", err)
	}
	rawBytes, _ := io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	if strings.Contains(string(rawBytes), "super-secret-value") || strings.Contains(string(rawBytes), `"value"`) {
		t.Fatalf("GET secret leaked value: %s", string(rawBytes))
	}
	sec2, err := c.UpdateSecret(ctx, sec.ID, "rotated-value")
	if err != nil || sec2.SecretVersion != 2 {
		t.Fatalf("UpdateSecret: %+v err=%v", sec2, err)
	}

	// Sandbox creating -> running transition.
	srv.SetNextCreateStatuses("creating", "running")
	sb, err := c.CreateSandbox(ctx, client.CreateSandboxRequest{
		Slug:       "web-1",
		VPC:        "dev",
		OCIImage:   "alpine:3.21",
		VCPU:       1,
		RAMMB:      256,
		DiskMB:     1024,
		Tags:       []string{"web"},
		Workspaces: []client.WorkspaceMountRequest{{WorkspaceID: ws.ID}},
		SecretIDs:  []string{sec.ID},
	})
	if err != nil || sb.Status != "creating" {
		t.Fatalf("CreateSandbox: %+v err=%v", sb, err)
	}
	sb, err = c.GetSandbox(ctx, "web-1")
	if err != nil || sb.Status != "running" {
		t.Fatalf("GetSandbox transition: %+v err=%v", sb, err)
	}

	// Firewall rule: {tag: "web"} resolves to {self: true, tag: "web"}, port specs parsed.
	rule, err := c.CreateFirewallRule(ctx, vpc.ID, client.FirewallRuleInput{
		Name:        "allow-web",
		Priority:    100,
		Action:      "allow",
		Source:      client.FirewallEndpointInput{Tag: "web"},
		Destination: client.FirewallEndpointInput{},
		Protocol:    "tcp",
		Ports:       []string{"80", "30000-32767"},
	})
	if err != nil {
		t.Fatalf("CreateFirewallRule: %v", err)
	}
	if !rule.Source.Self || rule.Source.Tag != "web" || !rule.Destination.Self {
		t.Fatalf("unexpected resolved firewall endpoints: src=%+v dst=%+v", rule.Source, rule.Destination)
	}
	if len(rule.Ports) != 2 || rule.Ports[0] != (client.PortRange{Start: 80, End: 80}) || rule.Ports[1] != (client.PortRange{Start: 30000, End: 32767}) {
		t.Fatalf("unexpected parsed ports: %+v", rule.Ports)
	}
	rule, err = c.UpdateFirewallRule(ctx, vpc.ID, rule.ID, client.FirewallRuleInput{
		Name:        "allow-web-v2",
		Priority:    110,
		Action:      "allow",
		Source:      client.FirewallEndpointInput{Tag: "web"},
		Destination: client.FirewallEndpointInput{Public: true},
		Protocol:    "tcp",
		Ports:       []string{"443"},
	})
	if err != nil || rule.Name != "allow-web-v2" || !rule.Destination.Public {
		t.Fatalf("UpdateFirewallRule: %+v err=%v", rule, err)
	}

	// VPC route create/update/list/delete.
	route, err := c.CreateVPCRoute(ctx, vpc.ID, client.VPCRouteInput{
		Name:            "egress",
		DestinationCIDR: "0.0.0.0/0",
		NextHopSandbox:  "web-1",
		SourceTags:      []string{"app"},
	})
	if err != nil || route.NextHopSandboxSlug != "web-1" {
		t.Fatalf("CreateVPCRoute: %+v err=%v", route, err)
	}
	route, err = c.UpdateVPCRoute(ctx, vpc.ID, route.ID, client.VPCRouteInput{
		Name:            "egress-v2",
		DestinationCIDR: "10.0.0.0/8",
		NextHopSandbox:  "web-1",
	})
	if err != nil || route.Name != "egress-v2" || route.DestinationCIDR != "10.0.0.0/8" {
		t.Fatalf("UpdateVPCRoute: %+v err=%v", route, err)
	}

	// Ports + tags + secret unbind/bind.
	exp, err := c.ExposePort(ctx, "web-1", 8080, true)
	if err != nil || !exp.IsPrimary || exp.Port != 8080 {
		t.Fatalf("ExposePort: %+v err=%v", exp, err)
	}
	if err := c.UnexposePort(ctx, "web-1", 8080); err != nil {
		t.Fatalf("UnexposePort: %v", err)
	}
	if _, err := c.UpdateSandboxTags(ctx, "web-1", []string{"web", "edge"}); err != nil {
		t.Fatalf("UpdateSandboxTags: %v", err)
	}
	if err := c.UnbindSecret(ctx, "web-1", sec.ID); err != nil {
		t.Fatalf("UnbindSecret: %v", err)
	}
	if _, err := c.BindSecret(ctx, "web-1", sec.ID); err != nil {
		t.Fatalf("BindSecret: %v", err)
	}

	// Suspend -> 409 invalid_state on exec and cp -> wake -> succeeds.
	srv.SetSandboxStatus("web-1", "suspended", "", "")
	var apiErr *client.APIError
	if _, err := c.ExecSandbox(ctx, "web-1", client.ExecRequest{Cmd: []string{"echo", "hi"}}); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "invalid_state" {
		t.Fatalf("expected 409 invalid_state on suspended exec, got %v", err)
	}
	if err := c.CopyFileToSandbox(ctx, "web-1", "/etc/app/conf", []byte("a"), 0o600); !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "invalid_state" {
		t.Fatalf("expected 409 invalid_state on suspended cp, got %v", err)
	}

	sb, err = c.WakeSandbox(ctx, "web-1")
	if err != nil || sb.Status != "running" || srv.WakeCalls("web-1") != 1 {
		t.Fatalf("WakeSandbox: %+v calls=%d err=%v", sb, srv.WakeCalls("web-1"), err)
	}

	srv.SetExecHandler(func(slug string, req client.ExecRequest) (int, client.ExecResponse, error) {
		return http.StatusOK, client.ExecResponse{ExitCode: 0, Stdout: "ok:" + strings.Join(req.Cmd, " ")}, nil
	})
	execRes, err := c.ExecSandbox(ctx, "web-1", client.ExecRequest{Cmd: []string{"echo", "hi"}})
	if err != nil || execRes.Stdout != "ok:echo hi" {
		t.Fatalf("ExecSandbox: %+v err=%v", execRes, err)
	}

	if err := c.CopyFileToSandbox(ctx, "web-1", "/etc/app/conf.yaml", []byte("hello"), 0o640); err != nil {
		t.Fatalf("CopyFileToSandbox: %v", err)
	}
	copied := srv.CopiedFiles("web-1")
	if len(copied) != 1 || copied[0].QueryPath != "/etc/app" || copied[0].EntryName != "conf.yaml" || copied[0].Mode != 0o640 || string(copied[0].Content) != "hello" {
		t.Fatalf("unexpected copied files: %+v", copied)
	}

	// Out-of-band drift hooks.
	srv.DeleteFirewallRuleOutOfBand(vpc.ID, rule.ID)
	if rules, err := c.ListFirewallRules(ctx, vpc.ID); err != nil || len(rules) != 0 {
		t.Fatalf("expected firewall rule deleted out-of-band: %+v err=%v", rules, err)
	}
	srv.DeleteVPCRouteOutOfBand(vpc.ID, route.ID)
	if routes, err := c.ListVPCRoutes(ctx, vpc.ID); err != nil || len(routes) != 0 {
		t.Fatalf("expected route deleted out-of-band: %+v err=%v", routes, err)
	}
	srv.DeleteSandboxOutOfBand("web-1")
	if _, err := c.GetSandbox(ctx, "web-1"); !errors.As(err, &apiErr) || !apiErr.IsNotFound() {
		t.Fatalf("expected sandbox 404 after OOB delete, got %v", err)
	}
	srv.DeleteSecretOutOfBand(sec.ID)
	if _, err := c.GetSecret(ctx, sec.ID); !errors.As(err, &apiErr) || !apiErr.IsNotFound() {
		t.Fatalf("expected secret 404 after OOB delete, got %v", err)
	}
	srv.DeleteWorkspaceOutOfBand(ws.ID)
	if _, err := c.GetWorkspace(ctx, ws.ID); !errors.As(err, &apiErr) || !apiErr.IsNotFound() {
		t.Fatalf("expected workspace 404 after OOB delete, got %v", err)
	}
	srv.DeleteVPCOutOfBand(vpc.Name)
	if _, err := c.GetVPC(ctx, vpc.ID); !errors.As(err, &apiErr) || !apiErr.IsNotFound() {
		t.Fatalf("expected vpc 404 after OOB delete, got %v", err)
	}
}

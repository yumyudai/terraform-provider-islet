package client

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type openAPISpec struct {
	Paths      map[string]map[string]openAPIOperation `json:"paths"`
	Components struct {
		Schemas map[string]openAPISchema `json:"schemas"`
	} `json:"components"`
}

type openAPIOperation struct {
	Parameters []struct {
		In   string `json:"in"`
		Name string `json:"name"`
	} `json:"parameters"`
	RequestBody *struct {
		Content map[string]json.RawMessage `json:"content"`
	} `json:"requestBody"`
}

type openAPISchema struct {
	Properties map[string]json.RawMessage `json:"properties"`
	Required   []string                   `json:"required"`
}

func jsonTags(t reflect.Type) map[string]bool {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	tags := make(map[string]bool)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		raw := f.Tag.Get("json")
		if raw == "" || raw == "-" {
			continue
		}
		name := strings.Split(raw, ",")[0]
		if name == "" || name == "-" {
			continue
		}
		tags[name] = true
	}
	return tags
}

func checkStructMatchesSchema(t *testing.T, spec openAPISpec, schemaName string, typ reflect.Type, checkRequired bool) {
	t.Helper()
	schema, ok := spec.Components.Schemas[schemaName]
	if !ok {
		t.Fatalf("OpenAPI schema %q not found", schemaName)
	}
	tags := jsonTags(typ)
	for tag := range tags {
		if _, exists := schema.Properties[tag]; !exists {
			t.Errorf("struct %s has json tag %q missing from OpenAPI schema %s", typ.Name(), tag, schemaName)
		}
	}
	if checkRequired {
		for _, req := range schema.Required {
			if !tags[req] {
				t.Errorf("OpenAPI schema %s requires property %q missing from struct %s", schemaName, req, typ.Name())
			}
		}
	}
}

func TestClientMatchesOpenAPISpec(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "openapi", "openapi-public.json"))
	if err != nil {
		t.Fatalf("read openapi spec: %v", err)
	}
	var spec openAPISpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse openapi spec: %v", err)
	}

	eps := clientEndpoints()
	if len(eps) == 0 {
		t.Fatal("clientEndpoints() returned empty slice")
	}

	seenSchemas := make(map[string]bool)
	for _, ep := range eps {
		pathItem, ok := spec.Paths[ep.path]
		if !ok {
			t.Errorf("endpoint %s %s not found in OpenAPI paths", ep.method, ep.path)
			continue
		}
		op, ok := pathItem[strings.ToLower(ep.method)]
		if !ok {
			t.Errorf("method %s not found on OpenAPI path %s", ep.method, ep.path)
			continue
		}

		// Verify query parameters exist on the OpenAPI operation.
		queryParams := make(map[string]bool)
		for _, p := range op.Parameters {
			if p.In == "query" {
				queryParams[p.Name] = true
			}
		}
		for _, qp := range ep.queryParams {
			if !queryParams[qp] {
				t.Errorf("endpoint %s %s query param %q missing from OpenAPI spec", ep.method, ep.path, qp)
			}
		}

		if ep.reqContentType != "" {
			if op.RequestBody == nil {
				t.Errorf("endpoint %s %s expects requestBody content-type %q but OpenAPI has none", ep.method, ep.path, ep.reqContentType)
			} else if _, ok := op.RequestBody.Content[ep.reqContentType]; !ok {
				t.Errorf("endpoint %s %s content-type %q missing from OpenAPI requestBody", ep.method, ep.path, ep.reqContentType)
			}
		}

		if ep.reqSchema != "" && ep.reqType != nil {
			key := "req:" + ep.reqSchema + ":" + ep.reqType.Name()
			if !seenSchemas[key] {
				seenSchemas[key] = true
				checkStructMatchesSchema(t, spec, ep.reqSchema, ep.reqType, true)
			}
		}
		if ep.respSchema != "" && ep.respType != nil {
			key := "resp:" + ep.respSchema + ":" + ep.respType.Name()
			if !seenSchemas[key] {
				seenSchemas[key] = true
				checkStructMatchesSchema(t, spec, ep.respSchema, ep.respType, true)
			}
		}
	}

	// Verify nested DTO structs referenced by top-level schemas.
	nested := []struct {
		schema string
		typ    reflect.Type
		req    bool
	}{
		{"ErrorResponse", reflect.TypeOf(ErrorResponse{}), true},
		{"VPC", reflect.TypeOf(VPC{}), true},
		{"VPCSandbox", reflect.TypeOf(VPCSandbox{}), true},
		{"FirewallEndpointInput", reflect.TypeOf(FirewallEndpointInput{}), false},
		{"FirewallEndpoint", reflect.TypeOf(FirewallEndpoint{}), false},
		{"PortRange", reflect.TypeOf(PortRange{}), true},
		{"WorkspaceMountRequest", reflect.TypeOf(WorkspaceMountRequest{}), true},
		{"WorkspaceAttachment", reflect.TypeOf(WorkspaceAttachment{}), true},
		{"WorkspaceUsage", reflect.TypeOf(WorkspaceUsage{}), true},
		{"FileEntry", reflect.TypeOf(FileEntry{}), true},
		{"PortExposure", reflect.TypeOf(PortExposure{}), true},
		{"FirewallRuleInput", reflect.TypeOf(FirewallRuleInput{}), true},
		{"FirewallRule", reflect.TypeOf(FirewallRule{}), true},
		{"VPCRouteInput", reflect.TypeOf(VPCRouteInput{}), true},
		{"VPCRoute", reflect.TypeOf(VPCRoute{}), true},
		{"Sandbox", reflect.TypeOf(Sandbox{}), true},
		{"Workspace", reflect.TypeOf(Workspace{}), true},
		{"Secret", reflect.TypeOf(Secret{}), true},
	}
	for _, n := range nested {
		checkStructMatchesSchema(t, spec, n.schema, n.typ, n.req)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type testTimeoutError struct {
	msg string
}

func (e testTimeoutError) Error() string { return e.msg }
func (e testTimeoutError) Timeout() bool { return true }
func (e testTimeoutError) Unwrap() error { return context.DeadlineExceeded }

func TestClientAuthCustomCAAndErrorScrubbing(t *testing.T) {
	const secretKey = "islet_sk_super_secret_test_value_12345"

	var gotAuth string
	mode := "ok"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch mode {
		case "ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vpcs":[]}`))
		case "429":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprintf(w, `{"code":"rate_limited","message":"quota hit for %s","suggestions":["rotate %s","wait"]}`, secretKey, secretKey)
		case "404":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","message":"sandbox missing"}`))
		}
	}))
	defer srv.Close()

	// Without ca_cert, self-signed TLS cert must fail verification.
	untrusted, err := New(srv.URL, secretKey, "")
	if err != nil {
		t.Fatalf("New without ca: %v", err)
	}
	if _, err := untrusted.ListVPCs(context.Background()); err == nil {
		t.Fatal("expected TLS verification error without ca_cert")
	}

	// Write server certificate PEM to temp file.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write ca cert: %v", err)
	}

	c, err := New(srv.URL, secretKey, caFile)
	if err != nil {
		t.Fatalf("New with ca: %v", err)
	}

	vpcs, err := c.ListVPCs(context.Background())
	if err != nil {
		t.Fatalf("ListVPCs with ca: %v", err)
	}
	if len(vpcs) != 0 {
		t.Fatalf("expected 0 vpcs, got %d", len(vpcs))
	}
	if gotAuth != "Bearer "+secretKey {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}

	mode = "429"
	_, err = c.ListVPCs(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.Status != http.StatusTooManyRequests || apiErr.Code != "rate_limited" || apiErr.RetryAfter != 5 {
		t.Fatalf("unexpected APIError fields: %+v", apiErr)
	}
	if apiErr.IsNotFound() {
		t.Fatal("429 error must not report IsNotFound()")
	}
	if strings.Contains(apiErr.Error(), secretKey) || strings.Contains(apiErr.Message, secretKey) {
		t.Fatalf("APIError leaked api key: %q", apiErr.Error())
	}
	if !strings.Contains(apiErr.Message, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in APIError.Message, got %q", apiErr.Message)
	}
	if len(apiErr.Suggestions) != 2 || strings.Contains(apiErr.Suggestions[0], secretKey) || !strings.Contains(apiErr.Suggestions[0], "[REDACTED]") {
		t.Fatalf("unexpected scrubbed suggestions: %+v", apiErr.Suggestions)
	}

	mode = "404"
	_, err = c.GetSandbox(context.Background(), "missing")
	if !errors.As(err, &apiErr) || !apiErr.IsNotFound() {
		t.Fatalf("expected IsNotFound() APIError, got %v", err)
	}

	// Transport error embedding API key and wrapping context.Canceled must scrub key while preserving errors.Is.
	c.httpClient.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, &url.Error{
			Op:  "Get",
			URL: "https://example.test/v1/vpcs?token=" + secretKey,
			Err: fmt.Errorf("dial failed with %s: %w", secretKey, context.Canceled),
		}
	})
	_, err = c.ListVPCs(context.Background())
	if err == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(err.Error(), secretKey) {
		t.Fatalf("transport error leaked api key: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in transport error, got %q", err.Error())
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected errors.Is(err, context.Canceled) to remain true for %v", err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || netErr.Timeout() {
		t.Fatalf("expected non-timeout net.Error for wrapped url.Error, got ok=%v err=%v", errors.As(err, &netErr), err)
	}

	// Transport timeout error embedding API key must scrub key and preserve net.Error.Timeout().
	c.httpClient.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, &url.Error{
			Op:  "Get",
			URL: "https://example.test/v1/vpcs?token=" + secretKey,
			Err: testTimeoutError{msg: "i/o timeout for " + secretKey},
		}
	})
	_, err = c.ListVPCs(context.Background())
	if err == nil {
		t.Fatal("expected timeout transport error")
	}
	if strings.Contains(err.Error(), secretKey) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("timeout error scrubbing failed: %q", err.Error())
	}
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected errors.As(err, &netErr) && netErr.Timeout() for %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected errors.Is(err, context.DeadlineExceeded) to remain true for %v", err)
	}

	// Non-net.Error scrubbed error must NOT falsely match net.Error.
	nonNetErr := scrubError(fmt.Errorf("non-network failure with %s", secretKey), secretKey)
	if strings.Contains(nonNetErr.Error(), secretKey) || !strings.Contains(nonNetErr.Error(), "[REDACTED]") {
		t.Fatalf("non-net error scrubbing failed: %q", nonNetErr.Error())
	}
	if errors.As(nonNetErr, &netErr) {
		t.Fatalf("non-net.Error must not match net.Error after scrubbing: %T %v", nonNetErr, nonNetErr)
	}

	// ScrubSecret direct tests.
	if got := ScrubSecret("a="+secretKey+" b="+secretKey, secretKey); got != "a=[REDACTED] b=[REDACTED]" {
		t.Fatalf("ScrubSecret mismatch: %q", got)
	}
	if got := ScrubSecret("unchanged", ""); got != "unchanged" {
		t.Fatalf("ScrubSecret empty secret mismatch: %q", got)
	}
}

func TestCopyFileToSandboxSplitsDirAndBaseTarEntry(t *testing.T) {
	var gotMethod, gotPath, gotQuery, gotContentType string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := New(srv.URL, "test-key", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := c.CopyFileToSandbox(context.Background(), "app-1", "/etc/app/config.yaml", []byte("hi"), 0o600); err != nil {
		t.Fatalf("CopyFileToSandbox: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/v1/sandboxes/app-1/cp" {
		t.Fatalf("path = %q, want /v1/sandboxes/app-1/cp", gotPath)
	}
	if gotQuery != "path=%2Fetc%2Fapp" {
		t.Fatalf("raw query = %q, want path=%%2Fetc%%2Fapp", gotQuery)
	}
	if gotContentType != "application/x-tar" {
		t.Fatalf("content-type = %q, want application/x-tar", gotContentType)
	}

	tr := tar.NewReader(bytes.NewReader(gotBody))
	hdr, err := tr.Next()
	if err != nil {
		t.Fatalf("tar next: %v", err)
	}
	if hdr.Format != tar.FormatUSTAR {
		t.Fatalf("tar format = %v, want USTAR (%v)", hdr.Format, tar.FormatUSTAR)
	}
	if hdr.Name != "config.yaml" {
		t.Fatalf("tar entry name = %q, want config.yaml", hdr.Name)
	}
	if hdr.Mode != 0o600 {
		t.Fatalf("tar entry mode = %o, want 600", hdr.Mode)
	}
	data, err := io.ReadAll(tr)
	if err != nil {
		t.Fatalf("tar read: %v", err)
	}
	if string(data) != "hi" {
		t.Fatalf("tar entry content = %q, want hi", string(data))
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatalf("expected single tar entry, got err=%v", err)
	}

	// Reject invalid destination paths.
	for _, bad := range []string{"", "relative/config.yaml", "/", "/etc/app/", "/etc/../secret", "/etc/a\x00b"} {
		if err := c.CopyFileToSandbox(context.Background(), "app-1", bad, []byte("x"), 0o644); err == nil {
			t.Errorf("expected error for invalid dst path %q", bad)
		}
	}
}

func TestClientPaginationUploadAndEmptyTags(t *testing.T) {
	var tagsBody string
	var uploadPath, uploadCT, uploadBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			offset := r.URL.Query().Get("offset")
			if offset == "0" || offset == "" {
				var items []Sandbox
				for i := 0; i < 100; i++ {
					items = append(items, Sandbox{Slug: fmt.Sprintf("sb-%d", i)})
				}
				_ = json.NewEncoder(w).Encode(SandboxListResponse{Sandboxes: items})
				return
			}
			_ = json.NewEncoder(w).Encode(SandboxListResponse{Sandboxes: []Sandbox{{Slug: "sb-100"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/ws-1/files":
			if r.URL.Query().Get("cursor") == "" {
				_ = json.NewEncoder(w).Encode(FileListResponse{
					Entries:    []FileEntry{{Name: "a.txt", Path: "/a.txt", Type: "file"}},
					NextCursor: "page2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(FileListResponse{
				Entries: []FileEntry{{Name: "b.txt", Path: "/b.txt", Type: "file"}},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/workspaces/ws-1/files/upload":
			uploadPath = r.URL.Query().Get("path")
			uploadCT = r.Header.Get("Content-Type")
			b, _ := io.ReadAll(r.Body)
			uploadBody = string(b)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sandboxes/sb-1/tags":
			b, _ := io.ReadAll(r.Body)
			tagsBody = string(bytes.TrimSpace(b))
			_ = json.NewEncoder(w).Encode(Sandbox{Slug: "sb-1", Tags: []string{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL, "k", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sbs, err := c.ListSandboxes(context.Background())
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(sbs) != 101 {
		t.Fatalf("expected 101 sandboxes across 2 pages, got %d", len(sbs))
	}

	files, err := c.ListWorkspaceFiles(context.Background(), "ws-1", "/")
	if err != nil {
		t.Fatalf("ListWorkspaceFiles: %v", err)
	}
	if len(files) != 2 || files[0].Name != "a.txt" || files[1].Name != "b.txt" {
		t.Fatalf("unexpected files: %+v", files)
	}

	if err := c.UploadWorkspaceFile(context.Background(), "ws-1", "/dir/hello.txt", []byte("world")); err != nil {
		t.Fatalf("UploadWorkspaceFile: %v", err)
	}
	if uploadPath != "/dir/hello.txt" || uploadCT != "application/octet-stream" || uploadBody != "world" {
		t.Fatalf("unexpected upload: path=%q ct=%q body=%q", uploadPath, uploadCT, uploadBody)
	}

	if _, err := c.UpdateSandboxTags(context.Background(), "sb-1", nil); err != nil {
		t.Fatalf("UpdateSandboxTags: %v", err)
	}
	if tagsBody != `{"tags":[]}` {
		t.Fatalf("expected empty tags JSON array, got %s", tagsBody)
	}
}

func TestExecHTTPTimeoutAndPerRequestTimeout(t *testing.T) {
	cases := []struct {
		name      string
		timeoutMS int64
		want      time.Duration
	}{
		{name: "zero_uses_default", timeoutMS: 0, want: defaultHTTPTimeout},
		{name: "short_uses_default", timeoutMS: 5000, want: defaultHTTPTimeout},
		{name: "long_adds_buffer", timeoutMS: 300000, want: 330 * time.Second},
		{name: "overflow_caps_cleanly", timeoutMS: math.MaxInt64, want: maxExecHTTPTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := execHTTPTimeout(tc.timeoutMS); got != tc.want {
				t.Fatalf("execHTTPTimeout(%d) = %v, want %v", tc.timeoutMS, got, tc.want)
			}
		})
	}

	c, err := New("http://example.test", "k", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.httpClient.Timeout != 0 {
		t.Fatalf("httpClient.Timeout = %v, want 0 (per-request timeout only)", c.httpClient.Timeout)
	}

	var gotDeadline time.Time
	var hasDeadline bool
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotDeadline, hasDeadline = r.Context().Deadline()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"exit_code":0}`)),
		}, nil
	})
	if _, err := c.ExecSandbox(context.Background(), "sb-1", ExecRequest{Cmd: []string{"true"}, TimeoutMS: 300000}); err != nil {
		t.Fatalf("ExecSandbox: %v", err)
	}
	if !hasDeadline {
		t.Fatal("expected ExecSandbox request context to have a deadline")
	}
	if rem := time.Until(gotDeadline); rem < 320*time.Second || rem > 335*time.Second {
		t.Fatalf("ExecSandbox remaining deadline = %v, want ~330s", rem)
	}

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	slowClient, err := New(slowSrv.URL, "k", "")
	if err != nil {
		t.Fatalf("New slowClient: %v", err)
	}
	err = slowClient.doRaw(context.Background(), 40*time.Millisecond, http.MethodGet, "/slow", nil, nil, "", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from custom per-request timeout, got %v", err)
	}
}

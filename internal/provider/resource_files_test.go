package provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestAccWorkspaceFileResource(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)

	ws, err := c.CreateWorkspace(context.Background(), "cfg-ws")
	if err != nil {
		t.Fatalf("CreateWorkspace failed: %v", err)
	}

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "local.txt")
	srcV1 := []byte("from-disk-v1\n")
	srcV2 := []byte("from-disk-v2\n")
	if err := os.WriteFile(srcPath, srcV1, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	b64Payload := []byte("binary\x00payload")
	b64Encoded := base64.StdEncoding.EncodeToString(b64Payload)

	contentV1Cfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_workspace_file" "cfg" {
  workspace_id = %q
  path         = "etc/app.conf"
  content      = "v1=true\n"
}

resource "islet_workspace_file" "from_file" {
  workspace_id = %q
  path         = "data/local.txt"
  source_file  = %q
}

resource "islet_workspace_file" "from_b64" {
  workspace_id   = %q
  path           = "bin/blob.dat"
  content_base64 = %q
}
`, ws.ID, ws.ID, srcPath, ws.ID, b64Encoded)

	contentV2Cfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_workspace_file" "cfg" {
  workspace_id = %q
  path         = "etc/app.conf"
  content      = "v2=true\n"
}

resource "islet_workspace_file" "from_file" {
  workspace_id = %q
  path         = "data/local.txt"
  source_file  = %q
}

resource "islet_workspace_file" "from_b64" {
  workspace_id   = %q
  path           = "bin/blob.dat"
  content_base64 = %q
}
`, ws.ID, ws.ID, srcPath, ws.ID, b64Encoded)

	var cfgID string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: contentV1Cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_workspace_file.cfg", "content_sha256", sha256Hex([]byte("v1=true\n"))),
					resource.TestCheckResourceAttr("islet_workspace_file.from_file", "content_sha256", sha256Hex(srcV1)),
					resource.TestCheckResourceAttr("islet_workspace_file.from_b64", "content_sha256", sha256Hex(b64Payload)),
					func(s *terraform.State) error {
						cfgID = s.RootModule().Resources["islet_workspace_file.cfg"].Primary.ID
						entries, err := c.ListWorkspaceFiles(context.Background(), ws.ID, "etc")
						if err != nil {
							return err
						}
						if len(entries) != 1 || entries[0].Name != "app.conf" {
							return fmt.Errorf("expected etc/app.conf in workspace, got %+v", entries)
						}
						return nil
					},
				),
			},
			// No-op re-plan.
			{
				Config:             contentV1Cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Updating content re-uploads in place with new content_sha256.
			{
				Config: contentV2Cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_workspace_file.cfg", "id", &cfgID),
					resource.TestCheckResourceAttr("islet_workspace_file.cfg", "content_sha256", sha256Hex([]byte("v2=true\n"))),
				),
			},
			// Modifying source_file on disk produces a content_sha256 diff and updates in place.
			{
				PreConfig: func() {
					if err := os.WriteFile(srcPath, srcV2, 0o600); err != nil {
						t.Fatalf("WriteFile v2 failed: %v", err)
					}
				},
				Config: contentV2Cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_workspace_file.from_file", "content_sha256", sha256Hex(srcV2)),
				),
			},
			// Out-of-band file deletion in mock is detected on Read and re-uploaded on apply.
			{
				PreConfig: func() {
					srv.DeleteWorkspaceFile(ws.ID, "etc/app.conf")
				},
				Config: contentV2Cfg,
				Check: func(_ *terraform.State) error {
					entries, err := c.ListWorkspaceFiles(context.Background(), ws.ID, "etc")
					if err != nil {
						return err
					}
					if len(entries) != 1 || entries[0].Name != "app.conf" {
						return fmt.Errorf("expected deleted workspace file to be re-uploaded, got %+v", entries)
					}
					return nil
				},
			},
		},
	})
}

func TestAccWorkspaceFileValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)
	ws, err := c.CreateWorkspace(context.Background(), "val-ws")
	if err != nil {
		t.Fatalf("CreateWorkspace failed: %v", err)
	}
	srcPath := filepath.Join(t.TempDir(), "local.txt")
	if err := os.WriteFile(srcPath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	cases := []struct {
		name string
		cfg  string
		want *regexp.Regexp
	}{
		{
			name: "traversal_path",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "../escape"
  content      = "nope"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)\.\.|invalid`),
		},
		{
			name: "trailing_slash",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "etc/"
  content      = "nope"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)end with '/'|invalid`),
		},
		{
			name: "trailing_slash_with_space",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "etc/ "
  content      = "nope"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)end with '/'|invalid`),
		},
		{
			name: "root_path",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "/"
  content      = "nope"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)root|end with '/'|invalid`),
		},
		{
			name: "conflicting_sources",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "etc/app.conf"
  content      = "a"
  source_file  = %q
}
`, ws.ID, srcPath),
			want: regexp.MustCompile(`(?i)only one|conflict`),
		},
		{
			name: "missing_source",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id = %q
  path         = "etc/app.conf"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)exactly one|missing`),
		},
		{
			name: "invalid_base64",
			cfg: fmt.Sprintf(`
resource "islet_workspace_file" "bad" {
  workspace_id   = %q
  path           = "bin/bad"
  content_base64 = "!!!not-base64!!!"
}
`, ws.ID),
			want: regexp.MustCompile(`(?i)base64|illegal`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(t),
				Steps: []resource.TestStep{
					{
						Config:      testProviderConfig(srv) + tc.cfg,
						ExpectError: tc.want,
					},
				},
			})
		})
	}
}

func TestAccSandboxFileResource(t *testing.T) {
	srv := testmock.NewServer(t)
	seedSandbox(t, srv, "default", "file-sb")

	v1Content := "listen: 0.0.0.0:8080\n"
	v2Content := "listen: 0.0.0.0:9090\n"

	createCfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_sandbox_file" "cfg" {
  sandbox = "file-sb"
  path    = "/etc/app/config.yaml"
  content = %q
  mode    = "0600"
}
`, v1Content)

	updateCfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_sandbox_file" "cfg" {
  sandbox = "file-sb"
  path    = "/etc/app/config.yaml"
  content = %q
  mode    = "0640"
}
`, v2Content)

	dotfileCfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_sandbox_file" "cfg" {
  sandbox = "file-sb"
  path    = "/etc/app/config.yaml"
  content = %q
  mode    = "0640"
}

resource "islet_sandbox_file" "dotenv" {
  sandbox = "file-sb"
  path    = "/etc/.env"
  content = "FOO=bar\n"
}
`, v2Content)

	var cfgID string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			// Start sandbox suspended to verify auto-wake + exact tar directory/entry/mode semantics.
			{
				PreConfig: func() {
					srv.SetSandboxStatus("file-sb", "suspended", "", "")
				},
				Config: createCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("islet_sandbox_file.cfg", "id"),
					resource.TestCheckResourceAttr("islet_sandbox_file.cfg", "content_sha256", sha256Hex([]byte(v1Content))),
					resource.TestCheckResourceAttr("islet_sandbox_file.cfg", "mode", "0600"),
					resource.TestCheckResourceAttr("islet_sandbox_file.cfg", "wake_if_suspended", "true"),
					func(s *terraform.State) error {
						cfgID = s.RootModule().Resources["islet_sandbox_file.cfg"].Primary.ID
						if calls := srv.WakeCalls("file-sb"); calls != 1 {
							return fmt.Errorf("expected 1 /wake call, got %d", calls)
						}
						recs := srv.CopiedFiles("file-sb")
						if len(recs) != 1 {
							return fmt.Errorf("expected 1 copied tar entry, got %d", len(recs))
						}
						rec := recs[0]
						if rec.QueryPath != "/etc/app" {
							return fmt.Errorf("expected query path /etc/app, got %q", rec.QueryPath)
						}
						if rec.EntryName != "config.yaml" {
							return fmt.Errorf("expected tar entry config.yaml, got %q", rec.EntryName)
						}
						if rec.Mode != 0o600 {
							return fmt.Errorf("expected tar mode 0600, got %#o", rec.Mode)
						}
						if !bytes.Equal(rec.Content, []byte(v1Content)) {
							return fmt.Errorf("expected content %q, got %q", v1Content, string(rec.Content))
						}
						return nil
					},
				),
			},
			// No-op re-plan.
			{
				Config:             createCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// In-place update on content and mode change.
			{
				Config: updateCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_sandbox_file.cfg", "id", &cfgID),
					resource.TestCheckResourceAttr("islet_sandbox_file.cfg", "content_sha256", sha256Hex([]byte(v2Content))),
					func(_ *terraform.State) error {
						recs := srv.CopiedFiles("file-sb")
						if len(recs) != 2 {
							return fmt.Errorf("expected 2 copied tar entries after update, got %d", len(recs))
						}
						rec := recs[1]
						if rec.Mode != 0o640 || !bytes.Equal(rec.Content, []byte(v2Content)) {
							return fmt.Errorf("unexpected updated tar entry: mode=%#o content=%q", rec.Mode, string(rec.Content))
						}
						return nil
					},
				),
			},
			// Dotfiles like /etc/.env are accepted cleanly.
			{
				Config: dotfileCfg,
				Check:  resource.TestCheckResourceAttr("islet_sandbox_file.dotenv", "mode", "0644"),
			},
			// Invalid paths & modes rejected client-side.
			{
				Config: testProviderConfig(srv) + `
resource "islet_sandbox_file" "bad" {
  sandbox = "file-sb"
  path    = "relative/path.txt"
  content = "x"
}
`,
				ExpectError: regexp.MustCompile(`(?i)absolute|invalid`),
			},
			{
				Config: testProviderConfig(srv) + `
resource "islet_sandbox_file" "bad" {
  sandbox = "file-sb"
  path    = "/etc/./foo"
  content = "x"
}
`,
				ExpectError: regexp.MustCompile(`(?i)invalid`),
			},
			{
				Config: testProviderConfig(srv) + `
resource "islet_sandbox_file" "bad" {
  sandbox = "file-sb"
  path    = "/etc/app/ok.txt"
  content = "x"
  mode    = "0999"
}
`,
				ExpectError: regexp.MustCompile(`(?i)octal|mode`),
			},
			// Deleting sandbox out-of-band removes resource from state.
			{
				PreConfig: func() {
					srv.DeleteSandboxOutOfBand("file-sb")
				},
				Config:             dotfileCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

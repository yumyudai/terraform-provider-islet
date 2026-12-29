package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccDataSources(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)
	ctx := context.Background()

	defVPC, err := c.GetVPC(ctx, "default")
	if err != nil {
		t.Fatalf("GetVPC(default) failed: %v", err)
	}
	sb, err := c.CreateSandbox(ctx, client.CreateSandboxRequest{
		Slug:     "ds-sb",
		VPC:      "default",
		OCIImage: "alpine:3.20",
		Tags:     []string{"web", "prod"},
		VCPU:     1,
		RAMMB:    256,
		DiskMB:   1024,
	})
	if err != nil {
		t.Fatalf("CreateSandbox failed: %v", err)
	}
	if _, err := c.ExposePort(ctx, sb.Slug, 8080, true); err != nil {
		t.Fatalf("ExposePort failed: %v", err)
	}
	ws, err := c.CreateWorkspace(ctx, "ds-ws")
	if err != nil {
		t.Fatalf("CreateWorkspace failed: %v", err)
	}
	sec, err := c.CreateSecret(ctx, "DS_TOKEN", "top-secret")
	if err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}

	cfg := testProviderConfig(srv) + fmt.Sprintf(`
data "islet_vpc" "by_name" {
  name = "default"
}

data "islet_vpc" "by_id" {
  id = %q
}

data "islet_sandbox" "sb" {
  slug = %q
}

data "islet_workspace" "by_id" {
  id = %q
}

data "islet_workspace" "by_name" {
  name = %q
}

data "islet_secret" "by_id" {
  id = %q
}

data "islet_secret" "by_name" {
  name = %q
}
`, defVPC.ID, sb.Slug, ws.ID, ws.Name, sec.ID, sec.Name)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.islet_vpc.by_name", "id", defVPC.ID),
					resource.TestCheckResourceAttr("data.islet_vpc.by_name", "name", "default"),
					resource.TestCheckResourceAttr("data.islet_vpc.by_name", "cidr", defVPC.CIDR),
					resource.TestCheckResourceAttr("data.islet_vpc.by_name", "is_default", "true"),
					resource.TestCheckResourceAttr("data.islet_vpc.by_id", "name", "default"),
					resource.TestCheckResourceAttr("data.islet_vpc.by_id", "id", defVPC.ID),

					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "id", sb.ID),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "slug", sb.Slug),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "vpc_id", defVPC.ID),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "vpc_name", "default"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "status", "running"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "internal_ip", sb.InternalIP),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "tags.#", "2"),
					resource.TestCheckTypeSetElemAttr("data.islet_sandbox.sb", "tags.*", "web"),
					resource.TestCheckTypeSetElemAttr("data.islet_sandbox.sb", "tags.*", "prod"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "port_exposures.#", "1"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "port_exposures.0.port", "8080"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "port_exposures.0.is_primary", "true"),
					resource.TestCheckResourceAttr("data.islet_sandbox.sb", "port_exposures.0.url", "https://ds-sb.islet.run"),

					resource.TestCheckResourceAttr("data.islet_workspace.by_id", "id", ws.ID),
					resource.TestCheckResourceAttr("data.islet_workspace.by_id", "name", ws.Name),
					resource.TestCheckResourceAttr("data.islet_workspace.by_id", "capacity_limit_bytes", fmt.Sprintf("%d", ws.CapacityLimitBytes)),
					resource.TestCheckResourceAttr("data.islet_workspace.by_name", "id", ws.ID),
					resource.TestCheckResourceAttr("data.islet_workspace.by_name", "name", ws.Name),

					resource.TestCheckResourceAttr("data.islet_secret.by_id", "id", sec.ID),
					resource.TestCheckResourceAttr("data.islet_secret.by_id", "name", sec.Name),
					resource.TestCheckResourceAttr("data.islet_secret.by_id", "secret_version", "1"),
					resource.TestCheckResourceAttr("data.islet_secret.by_name", "id", sec.ID),
					resource.TestCheckResourceAttr("data.islet_secret.by_name", "name", sec.Name),
				),
			},
			// Error cases: missing both, specifying both, non-existent name.
			{
				Config: testProviderConfig(srv) + `
data "islet_vpc" "bad" {}
`,
				ExpectError: regexp.MustCompile(`(?i)exactly one|missing`),
			},
			{
				Config: testProviderConfig(srv) + `
data "islet_vpc" "bad" {
  id   = "abc"
  name = "default"
}
`,
				ExpectError: regexp.MustCompile(`(?i)only one|conflict`),
			},
			{
				Config: testProviderConfig(srv) + `
data "islet_secret" "missing" {
  name = "DOES_NOT_EXIST"
}
`,
				ExpectError: regexp.MustCompile(`(?i)not found`),
			},
		},
	})
}

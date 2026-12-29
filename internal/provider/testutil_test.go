package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func testProviderFactories(t testing.TB) map[string]func() (tfprotov6.ProviderServer, error) {
	t.Helper()
	// OpenTofu rejects terraform-plugin-testing's default registry.terraform.io hostname
	// when a config uses an unqualified provider block, so pin the reattach address to
	// match main.go's ServeOpts.Address and testProviderConfig's required_providers source.
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "yumyudai")
	return map[string]func() (tfprotov6.ProviderServer, error){
		"islet": providerserver.NewProtocol6WithError(New("test")()),
	}
}

func testProviderConfig(srv *testmock.Server) string {
	return fmt.Sprintf(`
terraform {
  required_providers {
    islet = {
      source = "registry.opentofu.org/yumyudai/islet"
    }
  }
}

provider "islet" {
  api_url = %q
  api_key = %q
}
`, srv.URL(), srv.APIKey())
}

func newMockClient(t testing.TB, srv *testmock.Server) *client.Client {
	t.Helper()
	c, err := client.New(srv.URL(), srv.APIKey(), "")
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	return c
}

func seedSandbox(t testing.TB, srv *testmock.Server, vpc, slug string) *client.Sandbox {
	t.Helper()
	c := newMockClient(t, srv)
	sb, err := c.CreateSandbox(context.Background(), client.CreateSandboxRequest{
		Slug:     slug,
		VPC:      vpc,
		OCIImage: "alpine:3.20",
		VCPU:     1,
		RAMMB:    256,
		DiskMB:   1024,
	})
	if err != nil {
		t.Fatalf("CreateSandbox(%q in %q) failed: %v", slug, vpc, err)
	}
	return sb
}

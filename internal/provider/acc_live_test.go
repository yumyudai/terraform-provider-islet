package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

func TestLiveEndToEndStack(t *testing.T) {
	if os.Getenv("TF_ACC") == "" || os.Getenv("ISLET_API_KEY") == "" {
		t.Skip("skipping live acceptance test: set TF_ACC=1 and ISLET_API_KEY to run against a real islet.sh API")
	}

	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	suffix := fmt.Sprintf("%d-%s", time.Now().UTC().Unix(), hex.EncodeToString(raw[:]))
	vpcName := "tfacc-" + suffix
	sandboxSlug := "tfacc-" + suffix
	fileContent := fmt.Sprintf("hello-from-tfacc-%s\n", suffix)

	apiURL := strings.TrimSpace(os.Getenv("ISLET_API_URL"))
	if apiURL == "" {
		apiURL = defaultAPIURL
	}
	apiKey := strings.TrimSpace(os.Getenv("ISLET_API_KEY"))
	caCert := strings.TrimSpace(os.Getenv("ISLET_CA_CERT"))

	liveClient, err := client.New(apiURL, apiKey, caCert)
	if err != nil {
		t.Fatalf("client.New failed: %v", client.ScrubSecret(err.Error(), apiKey))
	}

	cfg := fmt.Sprintf(`
terraform {
  required_providers {
    islet = {
      source = "registry.opentofu.org/yumyudai/islet"
    }
  }
}

provider "islet" {}

resource "islet_vpc" "acc" {
  name = %q
}

resource "islet_firewall_rule" "intra" {
  vpc      = islet_vpc.acc.name
  name     = "allow-intra-vpc"
  priority = 100
  action   = "allow"
  protocol = "any"

  source = {
    self = true
  }

  destination = {
    self = true
  }
}

resource "islet_sandbox" "acc" {
  slug        = %q
  vpc         = islet_vpc.acc.name
  oci_image   = "docker.io/library/alpine:3.21"
  mode        = "ephemeral"
  ttl_seconds = 600
  cmd         = ["sleep", "300"]
  vcpu        = 1
  ram_mb      = 512
  disk_mb     = 2048

  depends_on = [islet_firewall_rule.intra]
}

resource "islet_sandbox_file" "hello" {
  sandbox = islet_sandbox.acc.slug
  path    = "/etc/tfacc/hello.txt"
  content = %q
  mode    = "0600"
}

resource "islet_exec" "read_hello" {
  sandbox               = islet_sandbox.acc.slug
  cmd                   = ["cat", "/etc/tfacc/hello.txt"]
  retry_until_exit_zero = true
  retry_timeout         = "1m"
  retry_interval        = "2s"

  triggers = {
    file_sha256 = islet_sandbox_file.hello.content_sha256
  }
}
`, vpcName, sandboxSlug, fileContent)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			for _, rs := range s.RootModule().Resources {
				switch rs.Type {
				case "islet_sandbox":
					slug := rs.Primary.Attributes["slug"]
					if slug == "" {
						continue
					}
					if _, err := liveClient.GetSandbox(ctx, slug); !isNotFound(err) {
						return fmt.Errorf("expected sandbox %q to be deleted, got err=%s", slug, client.ScrubSecret(fmt.Sprint(err), apiKey))
					}
				case "islet_vpc":
					if _, err := liveClient.GetVPC(ctx, rs.Primary.ID); !isNotFound(err) {
						return fmt.Errorf("expected vpc %q to be deleted, got err=%s", rs.Primary.ID, client.ScrubSecret(fmt.Sprint(err), apiKey))
					}
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("islet_vpc.acc", "id"),
					resource.TestCheckResourceAttr("islet_vpc.acc", "name", vpcName),
					resource.TestCheckResourceAttrSet("islet_vpc.acc", "cidr"),
					resource.TestCheckResourceAttrSet("islet_firewall_rule.intra", "id"),
					resource.TestCheckResourceAttrSet("islet_sandbox.acc", "id"),
					resource.TestCheckResourceAttr("islet_sandbox.acc", "slug", sandboxSlug),
					resource.TestCheckResourceAttr("islet_sandbox.acc", "mode", "ephemeral"),
					resource.TestCheckResourceAttr("islet_sandbox.acc", "status", "running"),
					resource.TestCheckResourceAttr("islet_sandbox_file.hello", "path", "/etc/tfacc/hello.txt"),
					resource.TestCheckResourceAttr("islet_sandbox_file.hello", "mode", "0600"),
					resource.TestCheckResourceAttr("islet_exec.read_hello", "exit_code", "0"),
					resource.TestCheckResourceAttr("islet_exec.read_hello", "stdout", fileContent),
				),
			},
			{
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
		},
	})
}

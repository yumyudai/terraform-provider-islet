package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccSandboxResource(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)

	var sandboxID, replacedID, sec1ID, sec2ID string

	baseDeps := testProviderConfig(srv) + `
resource "islet_vpc" "mesh" {
  name = "mesh"
}

resource "islet_workspace" "data" {
  name = "cp-data"
}

resource "islet_secret" "tok1" {
  name  = "TOKEN_ONE"
  value = "secret-one"
}

resource "islet_secret" "tok2" {
  name  = "TOKEN_TWO"
  value = "secret-two"
}
`

	createCfg := baseDeps + `
resource "islet_sandbox" "cp" {
  slug              = "cp-1"
  vpc               = islet_vpc.mesh.name
  oci_image         = "alpine:3.20"
  vcpu              = 1
  ram_mb            = 512
  disk_mb           = 2048
  nested_containers = true
  tags              = ["cp"]
  secret_ids        = [islet_secret.tok1.id]

  workspaces = [
    {
      workspace_id = islet_workspace.data.id
      mount_path   = "/data"
      access_mode  = "rw"
    }
  ]

  ports = [
    {
      port       = 8080
      is_primary = true
    }
  ]
}
`

	updateCfg := baseDeps + `
resource "islet_sandbox" "cp" {
  slug              = "cp-1"
  vpc               = islet_vpc.mesh.name
  oci_image         = "alpine:3.20"
  vcpu              = 1
  ram_mb            = 512
  disk_mb           = 2048
  nested_containers = true
  tags              = ["cp", "ready"]
  secret_ids        = [islet_secret.tok2.id]

  workspaces = [
    {
      workspace_id = islet_workspace.data.id
      mount_path   = "/data"
      access_mode  = "rw"
    }
  ]

  ports = [
    {
      port       = 8080
      is_primary = false
    },
    {
      port       = 9090
      is_primary = true
    }
  ]
}
`

	demotePrimaryCfg := baseDeps + `
resource "islet_sandbox" "cp" {
  slug              = "cp-1"
  vpc               = islet_vpc.mesh.name
  oci_image         = "alpine:3.20"
  vcpu              = 1
  ram_mb            = 512
  disk_mb           = 2048
  nested_containers = true
  tags              = ["cp", "ready"]
  secret_ids        = [islet_secret.tok2.id]

  workspaces = [
    {
      workspace_id = islet_workspace.data.id
      mount_path   = "/data"
      access_mode  = "rw"
    }
  ]

  ports = [
    {
      port       = 9090
      is_primary = false
    }
  ]
}
`

	replaceCfg := baseDeps + `
resource "islet_sandbox" "cp" {
  slug              = "cp-1"
  vpc               = islet_vpc.mesh.name
  oci_image         = "alpine:3.20"
  vcpu              = 2
  ram_mb            = 512
  disk_mb           = 2048
  nested_containers = true
  tags              = ["cp", "ready"]
  secret_ids        = [islet_secret.tok2.id]

  workspaces = [
    {
      workspace_id = islet_workspace.data.id
      mount_path   = "/data"
      access_mode  = "rw"
    }
  ]

  ports = [
    {
      port       = 9090
      is_primary = false
    }
  ]
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "islet_sandbox" {
					continue
				}
				if _, err := c.GetSandbox(context.Background(), rs.Primary.Attributes["slug"]); !isNotFound(err) {
					return fmt.Errorf("expected sandbox %q to be deleted, got err=%v", rs.Primary.Attributes["slug"], err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			// Create while mock initially reports "creating" twice before "running" (verifies wait_for_running polling).
			{
				PreConfig: func() {
					srv.SetNextCreateStatuses("creating", "creating", "running")
				},
				Config: createCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_sandbox.cp", "slug", "cp-1"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "vpc", "mesh"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "vpc_name", "mesh"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "status", "running"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "mode", "persistent"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "always_on", "false"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "nested_containers", "true"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "wait_for_running", "true"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "create_timeout", "5m"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "tags.#", "1"),
					resource.TestCheckTypeSetElemAttr("islet_sandbox.cp", "tags.*", "cp"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "ports.#", "1"),
					resource.TestCheckTypeSetElemNestedAttrs("islet_sandbox.cp", "ports.*", map[string]string{
						"port":       "8080",
						"is_primary": "true",
					}),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.#", "1"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.port", "8080"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.is_primary", "true"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.url", "https://cp-1.islet.run"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "workspaces.#", "1"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "workspaces.0.mount_path", "/data"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "workspaces.0.access_mode", "rw"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "secret_ids.#", "1"),
					resource.TestCheckResourceAttrSet("islet_sandbox.cp", "id"),
					resource.TestCheckResourceAttrSet("islet_sandbox.cp", "vpc_id"),
					resource.TestCheckResourceAttrSet("islet_sandbox.cp", "internal_ip"),
					resource.TestCheckResourceAttrSet("islet_sandbox.cp", "created_at"),
					resource.TestCheckResourceAttrSet("islet_sandbox.cp", "updated_at"),
					func(s *terraform.State) error {
						sandboxID = s.RootModule().Resources["islet_sandbox.cp"].Primary.ID
						sec1ID = s.RootModule().Resources["islet_secret.tok1"].Primary.ID
						sec2ID = s.RootModule().Resources["islet_secret.tok2"].Primary.ID
						return nil
					},
					resource.TestCheckTypeSetElemAttrPair("islet_sandbox.cp", "secret_ids.*", "islet_secret.tok1", "id"),
				),
			},
			// Immediate no-op re-plan.
			{
				Config:             createCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Out-of-band transition to "suspended" refreshes status cleanly without triggering Update or /wake.
			{
				PreConfig: func() {
					srv.SetSandboxStatus("cp-1", "suspended", "", "")
				},
				Config:             createCfg,
				ExpectNonEmptyPlan: false,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_sandbox.cp", "status", "suspended"),
					resource.TestCheckResourceAttrPtr("islet_sandbox.cp", "id", &sandboxID),
					func(_ *terraform.State) error {
						if calls := srv.WakeCalls("cp-1"); calls != 0 {
							return fmt.Errorf("expected 0 /wake calls on suspended Read, got %d", calls)
						}
						return nil
					},
				),
			},
			// In-place update modifying tags, ports (changing primary), and secret_ids without replacing sandbox.
			{
				Config: updateCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_sandbox.cp", "id", &sandboxID),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "tags.#", "2"),
					resource.TestCheckTypeSetElemAttr("islet_sandbox.cp", "tags.*", "cp"),
					resource.TestCheckTypeSetElemAttr("islet_sandbox.cp", "tags.*", "ready"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "secret_ids.#", "1"),
					resource.TestCheckTypeSetElemAttrPair("islet_sandbox.cp", "secret_ids.*", "islet_secret.tok2", "id"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "ports.#", "2"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.#", "2"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.port", "8080"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.is_primary", "false"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.url", "https://8080-cp-1.islet.run"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.1.port", "9090"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.1.is_primary", "true"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.1.url", "https://cp-1.islet.run"),
					func(_ *terraform.State) error {
						sb, err := c.GetSandbox(context.Background(), "cp-1")
						if err != nil {
							return err
						}
						if len(sb.SecretIDs) != 1 || sb.SecretIDs[0] != sec2ID || sec1ID == sec2ID {
							return fmt.Errorf("expected bound secret [%s], got %v", sec2ID, sb.SecretIDs)
						}
						return nil
					},
				),
			},
			// Demoting sole remaining primary port to is_primary=false also succeeds in place.
			{
				Config: demotePrimaryCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_sandbox.cp", "id", &sandboxID),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.#", "1"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.port", "9090"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.is_primary", "false"),
					resource.TestCheckResourceAttr("islet_sandbox.cp", "port_exposures.0.url", "https://9090-cp-1.islet.run"),
				),
			},
			// Immutable vcpu 1 -> 2 change triggers replacement.
			{
				Config: replaceCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_sandbox.cp", "vcpu", "2"),
					func(s *terraform.State) error {
						replacedID = s.RootModule().Resources["islet_sandbox.cp"].Primary.ID
						if replacedID == "" || replacedID == sandboxID {
							return fmt.Errorf("expected replaced sandbox ID to differ from %q, got %q", sandboxID, replacedID)
						}
						return nil
					},
				),
			},
			// Import by slug.
			{
				ResourceName:      "islet_sandbox.cp",
				ImportState:       true,
				ImportStateId:     "cp-1",
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccSandboxFailedCreate(t *testing.T) {
	now := time.Now().UTC()
	var getCount, deleteCount atomic.Int64
	var deleted atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(client.Sandbox{
				ID:        "00000000-0000-0000-0b01-000000000001",
				VPCID:     "00000000-0000-0000-0a01-000000000001",
				VPCName:   "default",
				Slug:      "broken-sb",
				Status:    "creating",
				Mode:      "persistent",
				OCIImage:  "registry.invalid/nope:latest",
				VCPU:      1,
				RAMMB:     256,
				DiskMB:    1024,
				CreatedAt: now,
				UpdatedAt: now,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/broken-sb":
			if deleted.Load() {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "not_found", Message: "not found"})
				return
			}
			status := "creating"
			reason, msg := "", ""
			if getCount.Add(1) >= 1 {
				status = "failed"
				reason = "image_pull_failed"
				msg = "manifest unknown for registry.invalid/nope:latest"
			}
			_ = json.NewEncoder(w).Encode(client.Sandbox{
				ID:             "00000000-0000-0000-0b01-000000000001",
				VPCID:          "00000000-0000-0000-0a01-000000000001",
				VPCName:        "default",
				Slug:           "broken-sb",
				Status:         status,
				FailureReason:  reason,
				FailureMessage: msg,
				Mode:           "persistent",
				OCIImage:       "registry.invalid/nope:latest",
				VCPU:           1,
				RAMMB:          256,
				DiskMB:         1024,
				CreatedAt:      now,
				UpdatedAt:      now,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/broken-sb":
			deleteCount.Add(1)
			deleted.Store(true)
			_ = json.NewEncoder(w).Encode(client.DeletedResponse{Deleted: true})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "not_found", Message: "not found"})
		}
	}))
	t.Cleanup(ts.Close)

	cfg := fmt.Sprintf(`
terraform {
  required_providers {
    islet = {
      source = "registry.opentofu.org/yumyudai/islet"
    }
  }
}

provider "islet" {
  api_url = %q
  api_key = "test-key"
}

resource "islet_sandbox" "bad" {
  slug      = "broken-sb"
  oci_image = "registry.invalid/nope:latest"
  vcpu      = 1
  ram_mb    = 256
  disk_mb   = 1024
}
`, ts.URL)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(_ *terraform.State) error {
			if got := deleteCount.Load(); got != 1 {
				return fmt.Errorf("expected failed sandbox to be persisted in state and deleted on destroy (DELETE count = 1), got %d", got)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				ExpectError: regexp.MustCompile(`image_pull_failed.*manifest unknown`),
			},
		},
	})
}

func TestAccSandboxPostCreatePortFailurePersistsState(t *testing.T) {
	now := time.Now().UTC()
	var deleteCount atomic.Int64
	var deleted atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(client.Sandbox{
				ID:        "00000000-0000-0000-0b01-000000000002",
				VPCID:     "00000000-0000-0000-0a01-000000000001",
				VPCName:   "default",
				Slug:      "port-fail-sb",
				Status:    "running",
				Mode:      "persistent",
				OCIImage:  "alpine:3.20",
				VCPU:      1,
				RAMMB:     256,
				DiskMB:    1024,
				CreatedAt: now,
				UpdatedAt: now,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/port-fail-sb/ports":
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "internal_error", Message: "port exposure failed"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/port-fail-sb":
			if deleted.Load() {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "not_found", Message: "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.Sandbox{
				ID:        "00000000-0000-0000-0b01-000000000002",
				VPCID:     "00000000-0000-0000-0a01-000000000001",
				VPCName:   "default",
				Slug:      "port-fail-sb",
				Status:    "running",
				Mode:      "persistent",
				OCIImage:  "alpine:3.20",
				VCPU:      1,
				RAMMB:     256,
				DiskMB:    1024,
				CreatedAt: now,
				UpdatedAt: now,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/port-fail-sb":
			deleteCount.Add(1)
			deleted.Store(true)
			_ = json.NewEncoder(w).Encode(client.DeletedResponse{Deleted: true})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "not_found", Message: "not found"})
		}
	}))
	t.Cleanup(ts.Close)

	cfg := fmt.Sprintf(`
terraform {
  required_providers {
    islet = {
      source = "registry.opentofu.org/yumyudai/islet"
    }
  }
}

provider "islet" {
  api_url = %q
  api_key = "test-key"
}

resource "islet_sandbox" "bad" {
  slug      = "port-fail-sb"
  oci_image = "alpine:3.20"
  vcpu      = 1
  ram_mb    = 256
  disk_mb   = 1024
  ports = [
    { port = 8080, is_primary = true },
  ]
}
`, ts.URL)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(_ *terraform.State) error {
			if got := deleteCount.Load(); got != 1 {
				return fmt.Errorf("expected sandbox after port exposure failure to be persisted in state and deleted on destroy (DELETE count = 1), got %d", got)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				ExpectError: regexp.MustCompile(`port exposure failed`),
			},
		},
	})
}

func TestAccSandboxVPCCanonicalization(t *testing.T) {
	srv := testmock.NewServer(t)

	cfg := testProviderConfig(srv) + `
resource "islet_vpc" "lab" {
  name = "lab"
}

resource "islet_sandbox" "by_id" {
  slug      = "by-id-sb"
  vpc       = islet_vpc.lab.id
  oci_image = "alpine:3.20"
  vcpu      = 1
  ram_mb    = 256
  disk_mb   = 1024
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPair("islet_sandbox.by_id", "vpc", "islet_vpc.lab", "id"),
					resource.TestCheckResourceAttrPair("islet_sandbox.by_id", "vpc_id", "islet_vpc.lab", "id"),
					resource.TestCheckResourceAttr("islet_sandbox.by_id", "vpc_name", "lab"),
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

func TestAccSandboxValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	base := testProviderConfig(srv)

	cases := []struct {
		name string
		body string
		want *regexp.Regexp
	}{
		{
			name: "multiple_primary_ports",
			body: `
resource "islet_sandbox" "bad" {
  oci_image = "alpine:3.20"
  vcpu      = 1
  ram_mb    = 256
  disk_mb   = 1024
  ports = [
    { port = 8080, is_primary = true },
    { port = 9090, is_primary = true },
  ]
}`,
			want: regexp.MustCompile(`(?i)at most one.*is_primary`),
		},
		{
			name: "duplicate_ports",
			body: `
resource "islet_sandbox" "bad" {
  oci_image = "alpine:3.20"
  vcpu      = 1
  ram_mb    = 256
  disk_mb   = 1024
  ports = [
    { port = 8080, is_primary = true },
    { port = 8080, is_primary = false },
  ]
}`,
			want: regexp.MustCompile(`(?i)duplicate port`),
		},
		{
			name: "invalid_create_timeout",
			body: `
resource "islet_sandbox" "bad" {
  oci_image      = "alpine:3.20"
  vcpu           = 1
  ram_mb         = 256
  disk_mb        = 1024
  create_timeout = "0s"
}`,
			want: regexp.MustCompile(`(?i)positive.*duration`),
		},
		{
			name: "warm_idle_timeout_sec_zero",
			body: `
resource "islet_sandbox" "bad" {
  oci_image             = "alpine:3.20"
  vcpu                  = 1
  ram_mb                = 256
  disk_mb               = 1024
  warm_idle_timeout_sec = 0
}`,
			want: regexp.MustCompile(`(?i)warm_idle_timeout_sec.*at least 1`),
		},
		{
			name: "bandwidth_up_mbps_zero",
			body: `
resource "islet_sandbox" "bad" {
  oci_image         = "alpine:3.20"
  vcpu              = 1
  ram_mb            = 256
  disk_mb           = 1024
  bandwidth_up_mbps = 0
}`,
			want: regexp.MustCompile(`(?i)bandwidth_up_mbps.*between 1 and 500`),
		},
		{
			name: "bandwidth_down_mbps_zero",
			body: `
resource "islet_sandbox" "bad" {
  oci_image           = "alpine:3.20"
  vcpu                = 1
  ram_mb              = 256
  disk_mb             = 1024
  bandwidth_down_mbps = 0
}`,
			want: regexp.MustCompile(`(?i)bandwidth_down_mbps.*between 1 and 500`),
		},
		{
			name: "nested_containers_scratch_zero",
			body: `
resource "islet_sandbox" "bad" {
  oci_image            = "alpine:3.20"
  vcpu                 = 1
  ram_mb               = 256
  disk_mb              = 1024
  nested_containers    = true
  container_scratch_mb = 0
}`,
			want: regexp.MustCompile(`(?i)container_scratch_mb.*at least.*1.*nested_containers`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(t),
				Steps: []resource.TestStep{
					{
						Config:      base + tc.body,
						ExpectError: tc.want,
					},
				},
			})
		})
	}
}

func TestAccSandboxNullComputedTransitionsToNonNull(t *testing.T) {
	now := time.Now().UTC()
	var populated atomic.Bool
	var tags []string
	var seq atomic.Int64

	curSandbox := func(slug, id string, vcpu int) client.Sandbox {
		sb := client.Sandbox{
			ID:                 id,
			VPCID:              "00000000-0000-0000-0a01-000000000001",
			VPCName:            "default",
			Slug:               slug,
			Status:             "running",
			Mode:               "persistent",
			OCIImage:           "alpine:3.20",
			VCPU:               vcpu,
			RAMMB:              256,
			DiskMB:             1024,
			WarmIdleTimeoutSec: 300,
			BandwidthUpMbps:    100,
			BandwidthDownMbps:  100,
			InternalIP:         "198.18.0.10",
			Tags:               tags,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if populated.Load() {
			sb.OCIDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			sb.InternalIPv6 = "fd00:18::10"
		}
		return sb
	}

	var curSlug, curID string
	var curVCPU int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			var req client.CreateSandboxRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			n := seq.Add(1)
			curSlug = fmt.Sprintf("auto-%d", n)
			curID = fmt.Sprintf("00000000-0000-0000-0b02-%012d", n)
			curVCPU = req.VCPU
			tags = req.Tags
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(curSandbox(curSlug, curID, curVCPU))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sandboxes/"+curSlug+"/tags":
			var req client.UpdateSandboxTagsRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			tags = req.Tags
			populated.Store(true)
			_ = json.NewEncoder(w).Encode(curSandbox(curSlug, curID, curVCPU))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/"+curSlug:
			_ = json.NewEncoder(w).Encode(curSandbox(curSlug, curID, curVCPU))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/"+curSlug:
			_ = json.NewEncoder(w).Encode(client.DeletedResponse{Deleted: true})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.ErrorResponse{Code: "not_found", Message: "not found"})
		}
	}))
	t.Cleanup(ts.Close)

	cfg := func(vcpu int, tagList string) string {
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
  api_key = "test-key"
}

resource "islet_sandbox" "sb" {
  oci_image = "alpine:3.20"
  vcpu      = %d
  ram_mb    = 256
  disk_mb   = 1024
  tags      = %s
}
`, ts.URL, vcpu, tagList)
	}

	var initialID string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: cfg(1, `["a"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("islet_sandbox.sb", "oci_digest"),
					resource.TestCheckNoResourceAttr("islet_sandbox.sb", "internal_ipv6"),
					resource.TestCheckResourceAttr("islet_sandbox.sb", "slug", "auto-1"),
					func(s *terraform.State) error {
						initialID = s.RootModule().Resources["islet_sandbox.sb"].Primary.ID
						return nil
					},
				),
			},
			// Updating tags in place transitions oci_digest and internal_ipv6 from null to non-null cleanly.
			{
				Config: cfg(1, `["a", "b"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_sandbox.sb", "id", &initialID),
					resource.TestCheckResourceAttr("islet_sandbox.sb", "slug", "auto-1"),
					resource.TestCheckResourceAttr("islet_sandbox.sb", "oci_digest", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
					resource.TestCheckResourceAttr("islet_sandbox.sb", "internal_ipv6", "fd00:18::10"),
				),
			},
			// Replacing via vcpu change with omitted slug produces a fresh auto-generated slug.
			{
				Config: cfg(2, `["a", "b"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_sandbox.sb", "vcpu", "2"),
					resource.TestCheckResourceAttr("islet_sandbox.sb", "slug", "auto-2"),
				),
			},
		},
	})
}

package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccFirewallRuleResource(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)
	if _, err := c.CreateVPC(context.Background(), client.CreateVPCRequest{Name: "cp-vpc"}); err != nil {
		t.Fatalf("CreateVPC(cp-vpc) failed: %v", err)
	}
	seedSandbox(t, srv, "cp-vpc", "cp-1")
	var ruleID string

	baseCfg := testProviderConfig(srv) + `
resource "islet_vpc" "lab" {
  name = "lab"
}
`

	tagCfg := baseCfg + `
resource "islet_firewall_rule" "egress" {
  vpc      = islet_vpc.lab.name
  name     = "allow-web"
  priority = 100
  action   = "allow"
  protocol = "tcp"
  ports    = ["80", "443", "30000-32767"]

  source = {
    tag = "k8s"
  }
  destination = {
    public = true
  }
}
`

	updatedCfg := baseCfg + `
resource "islet_firewall_rule" "egress" {
  vpc      = islet_vpc.lab.name
  name     = "deny-alt-web"
  priority = 200
  action   = "deny"
  protocol = "tcp"
  ports    = ["8080", "8443-8444"]

  source = {
    self = true
    tag  = "k8s"
  }
  destination = {
    public = true
  }
}
`

	sandboxCfg := func(sbRef string) string {
		return updatedCfg + fmt.Sprintf(`
resource "islet_firewall_rule" "from_cp" {
  vpc      = "cp-vpc"
  name     = "cp-egress"
  priority = 150
  action   = "allow"

  source = {
    sandbox = %q
  }
  destination = {
    cidr = "10.0.0.0/8"
  }
}
`, sbRef)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			c := newMockClient(t, srv)
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "islet_firewall_rule" {
					continue
				}
				rules, err := c.ListFirewallRules(context.Background(), rs.Primary.Attributes["vpc"])
				if isNotFound(err) {
					continue
				}
				if err != nil {
					return err
				}
				for _, r := range rules {
					if r.ID == rs.Primary.ID {
						return fmt.Errorf("expected firewall rule %q to be deleted", r.ID)
					}
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: tagCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "vpc", "lab"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "name", "allow-web"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "priority", "100"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "action", "allow"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "protocol", "tcp"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "ports.#", "3"),
					resource.TestCheckTypeSetElemAttr("islet_firewall_rule.egress", "ports.*", "80"),
					resource.TestCheckTypeSetElemAttr("islet_firewall_rule.egress", "ports.*", "443"),
					resource.TestCheckTypeSetElemAttr("islet_firewall_rule.egress", "ports.*", "30000-32767"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "source.tag", "k8s"),
					resource.TestCheckNoResourceAttr("islet_firewall_rule.egress", "source.self"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "destination.public", "true"),
					resource.TestCheckResourceAttrSet("islet_firewall_rule.egress", "id"),
					resource.TestCheckResourceAttrSet("islet_firewall_rule.egress", "vpc_id"),
					resource.TestCheckResourceAttrSet("islet_firewall_rule.egress", "created_at"),
					resource.TestCheckResourceAttrSet("islet_firewall_rule.egress", "updated_at"),
					func(s *terraform.State) error {
						ruleID = s.RootModule().Resources["islet_firewall_rule.egress"].Primary.ID
						return nil
					},
				),
			},
			// Immediate re-plan must be completely diff-free despite API returning {self:true, tag:"k8s"} and PortRange objects.
			{
				Config:             tagCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// In-place update changing name, priority, action, ports, and setting self = true without replace.
			{
				Config: updatedCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_firewall_rule.egress", "id", &ruleID),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "name", "deny-alt-web"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "priority", "200"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "action", "deny"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "ports.#", "2"),
					resource.TestCheckTypeSetElemAttr("islet_firewall_rule.egress", "ports.*", "8080"),
					resource.TestCheckTypeSetElemAttr("islet_firewall_rule.egress", "ports.*", "8443-8444"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "source.self", "true"),
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "source.tag", "k8s"),
				),
			},
			{
				ResourceName: "islet_firewall_rule.egress",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs := s.RootModule().Resources["islet_firewall_rule.egress"]
					return rs.Primary.Attributes["vpc"] + "/" + rs.Primary.ID, nil
				},
				ImportStateVerify: true,
			},
			// Rule referencing sandbox slug (cp-1) seeded out-of-band in cp-vpc (separate from islet_vpc.lab so destroy succeeds).
			{
				Config: sandboxCfg("cp-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_firewall_rule.from_cp", "protocol", "any"),
					resource.TestCheckResourceAttr("islet_firewall_rule.from_cp", "source.sandbox", "cp-1"),
					resource.TestCheckResourceAttr("islet_firewall_rule.from_cp", "destination.cidr", "10.0.0.0/8"),
				),
			},
			{
				Config:             sandboxCfg("cp-1"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			{
				ResourceName: "islet_firewall_rule.from_cp",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs := s.RootModule().Resources["islet_firewall_rule.from_cp"]
					return rs.Primary.Attributes["vpc"] + "/" + rs.Primary.ID, nil
				},
				ImportStateVerify: true,
			},
			// Out-of-band deletion triggers re-create.
			{
				PreConfig: func() {
					srv.DeleteFirewallRuleOutOfBand("lab", ruleID)
				},
				Config:             sandboxCfg("cp-1"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: sandboxCfg("cp-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_firewall_rule.egress", "name", "deny-alt-web"),
					func(s *terraform.State) error {
						newID := s.RootModule().Resources["islet_firewall_rule.egress"].Primary.ID
						if newID == "" || newID == ruleID {
							return fmt.Errorf("expected re-created rule ID to differ from %q, got %q", ruleID, newID)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestAccFirewallRuleSandboxUUIDPreserved(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)
	if _, err := c.CreateVPC(context.Background(), client.CreateVPCRequest{Name: "uuid-vpc"}); err != nil {
		t.Fatalf("CreateVPC failed: %v", err)
	}
	sb := seedSandbox(t, srv, "uuid-vpc", "cp-uuid")

	cfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_firewall_rule" "by_uuid" {
  vpc      = "uuid-vpc"
  priority = 100
  action   = "allow"

  source = {
    sandbox = %q
  }
  destination = {
    self = true
  }
}
`, sb.ID)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_firewall_rule.by_uuid", "source.sandbox", sb.ID),
					resource.TestCheckResourceAttr("islet_firewall_rule.by_uuid", "destination.self", "true"),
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

func TestAccFirewallRuleValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	base := testProviderConfig(srv)

	cases := []struct {
		name   string
		source string
		want   *regexp.Regexp
	}{
		{
			name:   "tag_with_public",
			source: `{ tag = "k8s", public = true }`,
			want:   regexp.MustCompile(`(?i)tag`),
		},
		{
			name:   "tag_with_cidr",
			source: `{ tag = "k8s", cidr = "10.0.0.0/8" }`,
			want:   regexp.MustCompile(`(?i)tag`),
		},
		{
			name:   "tag_with_sandbox",
			source: `{ tag = "k8s", sandbox = "cp-1" }`,
			want:   regexp.MustCompile(`(?i)tag`),
		},
		{
			name:   "self_with_public",
			source: `{ self = true, public = true }`,
			want:   regexp.MustCompile(`(?i)at most one`),
		},
		{
			name:   "self_false",
			source: `{ self = false }`,
			want:   regexp.MustCompile(`(?i)omit.*self.*false`),
		},
		{
			name:   "self_false_with_tag",
			source: `{ self = false, tag = "k8s" }`,
			want:   regexp.MustCompile(`(?i)omit.*self.*false`),
		},
		{
			name:   "public_false",
			source: `{ public = false }`,
			want:   regexp.MustCompile(`(?i)omit.*public.*false`),
		},
		{
			name:   "empty_sandbox",
			source: `{ sandbox = "" }`,
			want:   regexp.MustCompile(`(?i)omit.*sandbox.*empty`),
		},
		{
			name:   "empty_cidr",
			source: `{ cidr = "" }`,
			want:   regexp.MustCompile(`(?i)omit.*cidr.*empty`),
		},
		{
			name:   "empty_tag",
			source: `{ tag = "" }`,
			want:   regexp.MustCompile(`(?i)omit.*tag.*empty`),
		},
		{
			name:   "non_canonical_cidr",
			source: `{ cidr = "10.0.0.1/8" }`,
			want:   regexp.MustCompile(`10\.0\.0\.0/8`),
		},
		{
			name:   "ipv6_cidr",
			source: `{ cidr = "fd00::/48" }`,
			want:   regexp.MustCompile(`(?i)IPv6.*not yet supported`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(t),
				Steps: []resource.TestStep{
					{
						Config: base + fmt.Sprintf(`
resource "islet_firewall_rule" "bad" {
  vpc      = "default"
  priority = 100
  action   = "allow"
  source   = %s
  destination = {
    public = true
  }
}
`, tc.source),
						ExpectError: tc.want,
					},
				},
			})
		})
	}
}

func TestAccFirewallRulePortValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	base := testProviderConfig(srv)

	cases := []struct {
		name string
		port string
		want *regexp.Regexp
	}{
		{
			name: "leading_plus",
			port: "+80",
			want: regexp.MustCompile(`(?i)canonical port`),
		},
		{
			name: "leading_zero",
			port: "080",
			want: regexp.MustCompile(`(?i)canonical port`),
		},
		{
			name: "degenerate_range",
			port: "80-80",
			want: regexp.MustCompile(`(?i)start < end`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(t),
				Steps: []resource.TestStep{
					{
						Config: base + fmt.Sprintf(`
resource "islet_firewall_rule" "bad" {
  vpc      = "default"
  priority = 100
  action   = "allow"
  protocol = "tcp"
  ports    = [%q]
  source = {
    self = true
  }
  destination = {
    public = true
  }
}
`, tc.port),
						ExpectError: tc.want,
					},
				},
			})
		})
	}
}

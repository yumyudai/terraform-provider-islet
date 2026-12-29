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

func TestAccVPCRouteResource(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)
	if _, err := c.CreateVPC(context.Background(), client.CreateVPCRequest{Name: "mesh"}); err != nil {
		t.Fatalf("CreateVPC failed: %v", err)
	}
	router1 := seedSandbox(t, srv, "mesh", "router-1")
	router2 := seedSandbox(t, srv, "mesh", "router-2")

	var routeID string

	createCfg := testProviderConfig(srv) + `
resource "islet_vpc_route" "egress" {
  vpc              = "mesh"
  name             = "default-egress"
  destination_cidr = "0.0.0.0/0"
  next_hop_sandbox = "router-1"
  source_tags      = ["worker"]
}
`

	updateCfg := testProviderConfig(srv) + `
resource "islet_vpc_route" "egress" {
  vpc              = "mesh"
  name             = "corp-route"
  destination_cidr = "10.20.0.0/16"
  next_hop_sandbox = "router-2"
  source_tags      = ["worker", "batch"]
}
`

	uuidCfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_vpc_route" "by_uuid" {
  vpc              = "mesh"
  destination_cidr = "172.16.0.0/12"
  next_hop_sandbox = %q
}
`, router1.ID)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "islet_vpc_route" {
					continue
				}
				routes, err := c.ListVPCRoutes(context.Background(), rs.Primary.Attributes["vpc"])
				if isNotFound(err) {
					continue
				}
				if err != nil {
					return err
				}
				for _, rt := range routes {
					if rt.ID == rs.Primary.ID {
						return fmt.Errorf("expected route %q to be deleted", rt.ID)
					}
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: createCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "vpc", "mesh"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "name", "default-egress"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "destination_cidr", "0.0.0.0/0"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox", "router-1"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox_id", router1.ID),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox_slug", "router-1"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_status", "running"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "source_tags.#", "1"),
					resource.TestCheckTypeSetElemAttr("islet_vpc_route.egress", "source_tags.*", "worker"),
					resource.TestCheckResourceAttrSet("islet_vpc_route.egress", "id"),
					resource.TestCheckResourceAttrSet("islet_vpc_route.egress", "vpc_id"),
					resource.TestCheckResourceAttrSet("islet_vpc_route.egress", "created_at"),
					resource.TestCheckResourceAttrSet("islet_vpc_route.egress", "updated_at"),
					func(s *terraform.State) error {
						routeID = s.RootModule().Resources["islet_vpc_route.egress"].Primary.ID
						return nil
					},
				),
			},
			{
				Config:             createCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// In-place update changing destination_cidr, next_hop_sandbox, source_tags, and name without replace.
			{
				Config: updateCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_vpc_route.egress", "id", &routeID),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "name", "corp-route"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "destination_cidr", "10.20.0.0/16"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox", "router-2"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox_id", router2.ID),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "next_hop_sandbox_slug", "router-2"),
					resource.TestCheckResourceAttr("islet_vpc_route.egress", "source_tags.#", "2"),
					resource.TestCheckTypeSetElemAttr("islet_vpc_route.egress", "source_tags.*", "worker"),
					resource.TestCheckTypeSetElemAttr("islet_vpc_route.egress", "source_tags.*", "batch"),
				),
			},
			{
				ResourceName: "islet_vpc_route.egress",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs := s.RootModule().Resources["islet_vpc_route.egress"]
					return rs.Primary.Attributes["vpc"] + "/" + rs.Primary.ID, nil
				},
				ImportStateVerify: true,
			},
			// UUID form preserved without drift.
			{
				Config: uuidCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_vpc_route.by_uuid", "next_hop_sandbox", router1.ID),
					resource.TestCheckResourceAttr("islet_vpc_route.by_uuid", "next_hop_sandbox_slug", "router-1"),
				),
			},
			{
				Config:             uuidCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Out-of-band delete on route triggers re-create.
			{
				PreConfig: func() {
					srv.DeleteVPCRouteOutOfBand("mesh", routeID)
				},
				Config:             updateCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: updateCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						newID := s.RootModule().Resources["islet_vpc_route.egress"].Primary.ID
						if newID == "" || newID == routeID {
							return fmt.Errorf("expected re-created route ID to differ from %q, got %q", routeID, newID)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestAccVPCRouteValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	base := testProviderConfig(srv)

	cases := []struct {
		name string
		cidr string
		want *regexp.Regexp
	}{
		{
			name: "non_canonical_destination_cidr",
			cidr: "10.20.0.1/16",
			want: regexp.MustCompile(`10\.20\.0\.0/16`),
		},
		{
			name: "ipv6_destination_cidr",
			cidr: "fd00::/48",
			want: regexp.MustCompile(`(?i)IPv6.*not yet supported`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories(t),
				Steps: []resource.TestStep{
					{
						Config: base + fmt.Sprintf(`
resource "islet_vpc_route" "bad" {
  vpc              = "default"
  destination_cidr = %q
  next_hop_sandbox = "router-1"
}
`, tc.cidr),
						ExpectError: tc.want,
					},
				},
			})
		})
	}
}

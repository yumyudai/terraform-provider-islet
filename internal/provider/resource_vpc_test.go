package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccVPCResource(t *testing.T) {
	srv := testmock.NewServer(t)
	var firstID string

	cfg := testProviderConfig(srv) + `
resource "islet_vpc" "lab" {
  name = "lab"
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			c := newMockClient(t, srv)
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "islet_vpc" {
					continue
				}
				if _, err := c.GetVPC(context.Background(), rs.Primary.ID); !isNotFound(err) {
					return fmt.Errorf("expected vpc %q to be deleted, got err=%v", rs.Primary.ID, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_vpc.lab", "name", "lab"),
					resource.TestCheckResourceAttr("islet_vpc.lab", "is_default", "false"),
					resource.TestCheckResourceAttrSet("islet_vpc.lab", "id"),
					resource.TestCheckResourceAttrSet("islet_vpc.lab", "cidr"),
					resource.TestCheckResourceAttrSet("islet_vpc.lab", "created_at"),
					resource.TestCheckResourceAttrSet("islet_vpc.lab", "updated_at"),
					func(s *terraform.State) error {
						firstID = s.RootModule().Resources["islet_vpc.lab"].Primary.ID
						return nil
					},
				),
			},
			{
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			{
				ResourceName:      "islet_vpc.lab",
				ImportState:       true,
				ImportStateId:     "lab",
				ImportStateVerify: true,
			},
			{
				PreConfig: func() {
					srv.DeleteVPCOutOfBand("lab")
				},
				Config:             cfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_vpc.lab", "name", "lab"),
					func(s *terraform.State) error {
						newID := s.RootModule().Resources["islet_vpc.lab"].Primary.ID
						if newID == "" || newID == firstID {
							return fmt.Errorf("expected re-created vpc ID to differ from %q, got %q", firstID, newID)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestProviderMissingAPIKey(t *testing.T) {
	t.Setenv("ISLET_API_KEY", "")
	t.Setenv("ISLET_API_URL", "")
	t.Setenv("ISLET_CA_CERT", "")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: `
provider "islet" {}

resource "islet_vpc" "lab" {
  name = "lab"
}
`,
				ExpectError: regexp.MustCompile(`(?i)api_key|ISLET_API_KEY`),
			},
		},
	})
}

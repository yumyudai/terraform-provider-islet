package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccWorkspaceResource(t *testing.T) {
	srv := testmock.NewServer(t)
	c := newMockClient(t, srv)

	var firstID, secondID string

	createCfg := testProviderConfig(srv) + `
resource "islet_workspace" "data" {
  name = "proj-alpha"
}
`

	renameCfg := testProviderConfig(srv) + `
resource "islet_workspace" "data" {
  name = "proj-beta"
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		CheckDestroy: func(s *terraform.State) error {
			for _, rs := range s.RootModule().Resources {
				if rs.Type != "islet_workspace" {
					continue
				}
				if _, err := c.GetWorkspace(context.Background(), rs.Primary.ID); !isNotFound(err) {
					return fmt.Errorf("expected workspace %q to be deleted, got err=%v", rs.Primary.ID, err)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: createCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_workspace.data", "name", "proj-alpha"),
					resource.TestCheckResourceAttrSet("islet_workspace.data", "id"),
					resource.TestCheckResourceAttrSet("islet_workspace.data", "capacity_limit_bytes"),
					resource.TestCheckResourceAttrSet("islet_workspace.data", "created_at"),
					resource.TestCheckResourceAttrSet("islet_workspace.data", "updated_at"),
					func(s *terraform.State) error {
						firstID = s.RootModule().Resources["islet_workspace.data"].Primary.ID
						return nil
					},
				),
			},
			{
				Config:             createCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Renaming forces replacement.
			{
				Config: renameCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_workspace.data", "name", "proj-beta"),
					func(s *terraform.State) error {
						secondID = s.RootModule().Resources["islet_workspace.data"].Primary.ID
						if secondID == "" || secondID == firstID {
							return fmt.Errorf("expected workspace replacement ID to differ from %q, got %q", firstID, secondID)
						}
						return nil
					},
				),
			},
			{
				ResourceName:      "islet_workspace.data",
				ImportState:       true,
				ImportStateVerify: true,
			},
			// Out-of-band deletion triggers re-create on next plan.
			{
				PreConfig: func() {
					srv.DeleteWorkspaceOutOfBand(secondID)
				},
				Config:             renameCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: renameCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						newID := s.RootModule().Resources["islet_workspace.data"].Primary.ID
						if newID == "" || newID == secondID {
							return fmt.Errorf("expected re-created workspace ID to differ from %q, got %q", secondID, newID)
						}
						return nil
					},
				),
			},
		},
	})
}

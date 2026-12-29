package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

type stateAbsentSubstringCheck struct {
	forbidden []string
}

func (c stateAbsentSubstringCheck) CheckState(_ context.Context, req statecheck.CheckStateRequest, resp *statecheck.CheckStateResponse) {
	raw, err := json.Marshal(req.State)
	if err != nil {
		resp.Error = fmt.Errorf("marshal tfjson state: %w", err)
		return
	}
	for _, s := range c.forbidden {
		if bytes.Contains(raw, []byte(s)) {
			resp.Error = fmt.Errorf("raw tfjson state must not contain write-only secret value %q", s)
			return
		}
	}
}

func checkRawStateExcludes(forbidden ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		raw, err := json.Marshal(s)
		if err != nil {
			return fmt.Errorf("marshal terraform.State: %w", err)
		}
		for _, sub := range forbidden {
			if bytes.Contains(raw, []byte(sub)) {
				return fmt.Errorf("raw terraform.State must not contain write-only secret value %q", sub)
			}
		}
		return nil
	}
}

func TestAccSecretResource(t *testing.T) {
	t.Run("value_sensitive", func(t *testing.T) {
		srv := testmock.NewServer(t)
		c := newMockClient(t, srv)
		var secretID string

		createCfg := testProviderConfig(srv) + `
resource "islet_secret" "api_tok" {
  name  = "API_TOKEN"
  value = "tok-v1"
}
`
		rotateCfg := testProviderConfig(srv) + `
resource "islet_secret" "api_tok" {
  name  = "API_TOKEN"
  value = "tok-v2"
}
`

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: testProviderFactories(t),
			CheckDestroy: func(s *terraform.State) error {
				for _, rs := range s.RootModule().Resources {
					if rs.Type != "islet_secret" {
						continue
					}
					if _, err := c.GetSecret(context.Background(), rs.Primary.ID); !isNotFound(err) {
						return fmt.Errorf("expected secret %q to be deleted, got err=%v", rs.Primary.ID, err)
					}
				}
				return nil
			},
			Steps: []resource.TestStep{
				{
					Config: createCfg,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("islet_secret.api_tok", "name", "API_TOKEN"),
						resource.TestCheckResourceAttr("islet_secret.api_tok", "value", "tok-v1"),
						resource.TestCheckResourceAttr("islet_secret.api_tok", "secret_version", "1"),
						resource.TestCheckResourceAttrSet("islet_secret.api_tok", "id"),
						resource.TestCheckResourceAttrSet("islet_secret.api_tok", "created_at"),
						resource.TestCheckResourceAttrSet("islet_secret.api_tok", "updated_at"),
						func(s *terraform.State) error {
							secretID = s.RootModule().Resources["islet_secret.api_tok"].Primary.ID
							return nil
						},
					),
				},
				{
					Config:             createCfg,
					PlanOnly:           true,
					ExpectNonEmptyPlan: false,
				},
				// Rotating value updates in place and bumps secret_version 1 -> 2.
				{
					Config: rotateCfg,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttrPtr("islet_secret.api_tok", "id", &secretID),
						resource.TestCheckResourceAttr("islet_secret.api_tok", "value", "tok-v2"),
						resource.TestCheckResourceAttr("islet_secret.api_tok", "secret_version", "2"),
					),
				},
				{
					ResourceName:            "islet_secret.api_tok",
					ImportState:             true,
					ImportStateVerify:       true,
					ImportStateVerifyIgnore: []string{"value"},
				},
				{
					PreConfig: func() {
						srv.DeleteSecretOutOfBand(secretID)
					},
					Config:             rotateCfg,
					PlanOnly:           true,
					ExpectNonEmptyPlan: true,
				},
				{
					Config: rotateCfg,
					Check: resource.ComposeAggregateTestCheckFunc(
						func(s *terraform.State) error {
							newID := s.RootModule().Resources["islet_secret.api_tok"].Primary.ID
							if newID == "" || newID == secretID {
								return fmt.Errorf("expected re-created secret ID to differ from %q, got %q", secretID, newID)
							}
							return nil
						},
					),
				},
			},
		})
	})

	t.Run("value_wo", func(t *testing.T) {
		srv := testmock.NewServer(t)
		c := newMockClient(t, srv)
		var secretID string

		createCfg := testProviderConfig(srv) + `
resource "islet_secret" "wo_tok" {
  name             = "WO_TOKEN"
  value_wo         = "super-secret-1"
  value_wo_version = 1
}
`
		rotateCfg := testProviderConfig(srv) + `
resource "islet_secret" "wo_tok" {
  name             = "WO_TOKEN"
  value_wo         = "super-secret-2"
  value_wo_version = 2
}
`

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: testProviderFactories(t),
			CheckDestroy: func(s *terraform.State) error {
				for _, rs := range s.RootModule().Resources {
					if rs.Type != "islet_secret" {
						continue
					}
					if _, err := c.GetSecret(context.Background(), rs.Primary.ID); !isNotFound(err) {
						return fmt.Errorf("expected secret %q to be deleted, got err=%v", rs.Primary.ID, err)
					}
				}
				return nil
			},
			Steps: []resource.TestStep{
				{
					Config: createCfg,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("islet_secret.wo_tok", "name", "WO_TOKEN"),
						resource.TestCheckResourceAttr("islet_secret.wo_tok", "secret_version", "1"),
						resource.TestCheckResourceAttr("islet_secret.wo_tok", "value_wo_version", "1"),
						resource.TestCheckNoResourceAttr("islet_secret.wo_tok", "value"),
						resource.TestCheckNoResourceAttr("islet_secret.wo_tok", "value_wo"),
						checkRawStateExcludes("super-secret-1"),
						func(s *terraform.State) error {
							secretID = s.RootModule().Resources["islet_secret.wo_tok"].Primary.ID
							return nil
						},
					),
					ConfigStateChecks: []statecheck.StateCheck{
						statecheck.ExpectKnownValue("islet_secret.wo_tok", tfjsonpath.New("value_wo"), knownvalue.Null()),
						statecheck.ExpectKnownValue("islet_secret.wo_tok", tfjsonpath.New("value"), knownvalue.Null()),
						stateAbsentSubstringCheck{forbidden: []string{"super-secret-1"}},
					},
				},
				{
					Config:             createCfg,
					PlanOnly:           true,
					ExpectNonEmptyPlan: false,
				},
				// Incrementing value_wo_version rotates secret in place without storing plaintext in state.
				{
					Config: rotateCfg,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttrPtr("islet_secret.wo_tok", "id", &secretID),
						resource.TestCheckResourceAttr("islet_secret.wo_tok", "secret_version", "2"),
						resource.TestCheckResourceAttr("islet_secret.wo_tok", "value_wo_version", "2"),
						resource.TestCheckNoResourceAttr("islet_secret.wo_tok", "value"),
						resource.TestCheckNoResourceAttr("islet_secret.wo_tok", "value_wo"),
						checkRawStateExcludes("super-secret-1", "super-secret-2"),
					),
					ConfigStateChecks: []statecheck.StateCheck{
						statecheck.ExpectKnownValue("islet_secret.wo_tok", tfjsonpath.New("value_wo"), knownvalue.Null()),
						statecheck.ExpectKnownValue("islet_secret.wo_tok", tfjsonpath.New("value"), knownvalue.Null()),
						stateAbsentSubstringCheck{forbidden: []string{"super-secret-1", "super-secret-2"}},
					},
				},
			},
		})
	})
}

func TestAccSecretValidation(t *testing.T) {
	srv := testmock.NewServer(t)
	base := testProviderConfig(srv)

	cases := []struct {
		name string
		body string
		want *regexp.Regexp
	}{
		{
			name: "neither_value_nor_value_wo",
			body: `
resource "islet_secret" "bad" {
  name = "EMPTY"
}`,
			want: regexp.MustCompile(`(?i)(value.*value_wo|must be set)`),
		},
		{
			name: "both_value_and_value_wo",
			body: `
resource "islet_secret" "bad" {
  name             = "BOTH"
  value            = "a"
  value_wo         = "b"
  value_wo_version = 1
}`,
			want: regexp.MustCompile(`(?i)(cannot both|mutually exclusive)`),
		},
		{
			name: "value_wo_without_version",
			body: `
resource "islet_secret" "bad" {
  name     = "NO_VER"
  value_wo = "b"
}`,
			want: regexp.MustCompile(`(?i)value_wo_version`),
		},
		{
			name: "value_with_value_wo_version",
			body: `
resource "islet_secret" "bad" {
  name             = "BAD_VER"
  value            = "a"
  value_wo_version = 1
}`,
			want: regexp.MustCompile(`(?i)value_wo_version`),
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

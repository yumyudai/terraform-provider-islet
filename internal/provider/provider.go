package provider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

const defaultAPIURL = "https://islet.sh"

var _ provider.Provider = &IsletProvider{}

// IsletProvider defines the provider implementation for islet.sh.
type IsletProvider struct {
	version string
}

// IsletProviderModel describes the provider configuration block.
type IsletProviderModel struct {
	APIURL types.String `tfsdk:"api_url"`
	APIKey types.String `tfsdk:"api_key"`
	CACert types.String `tfsdk:"ca_cert"`
}

// ProviderData holds the configured API client and secret values passed to resources and data sources.
type ProviderData struct {
	Client *client.Client
	APIKey string
}

// New returns a constructor function for the islet provider.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &IsletProvider{
			version: version,
		}
	}
}

func (p *IsletProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "islet"
	resp.Version = p.version
}

func (p *IsletProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage islet.sh microVM sandboxes, VPCs, firewall rules, custom routes, workspaces, and secrets.",
		Attributes: map[string]schema.Attribute{
			"api_url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Base URL for the islet.sh API. Can also be set via the `ISLET_API_URL` environment variable. Defaults to `https://islet.sh`.",
			},
			"api_key": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Bearer API key used to authenticate against the islet.sh API. Can also be set via the `ISLET_API_KEY` environment variable.",
			},
			"ca_cert": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Path to a PEM-encoded CA certificate file appended to the system root pool (useful for staging or self-signed clusters). Can also be set via the `ISLET_CA_CERT` environment variable.",
			},
		},
	}
}

func (p *IsletProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config IsletProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.APIURL.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_url"),
			"Unknown islet API URL",
			"The provider cannot create the islet API client because `api_url` is unknown. Set a known value or use the `ISLET_API_URL` environment variable.",
		)
	}
	if config.APIKey.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_key"),
			"Unknown islet API key",
			"The provider cannot create the islet API client because `api_key` is unknown. Set a known value or use the `ISLET_API_KEY` environment variable.",
		)
	}
	if config.CACert.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("ca_cert"),
			"Unknown islet CA certificate path",
			"The provider cannot create the islet API client because `ca_cert` is unknown. Set a known value or use the `ISLET_CA_CERT` environment variable.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	apiURL := resolveStringConfig(config.APIURL, "ISLET_API_URL", defaultAPIURL)
	apiKey := resolveStringConfig(config.APIKey, "ISLET_API_KEY", "")
	caCert := resolveStringConfig(config.CACert, "ISLET_CA_CERT", "")

	if apiKey == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("api_key"),
			"Missing islet API key",
			"Set `api_key` in the provider configuration block or export the `ISLET_API_KEY` environment variable.",
		)
		return
	}

	c, err := client.New(apiURL, apiKey, caCert)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Unable to create islet API client", err, apiKey)
		return
	}

	data := &ProviderData{
		Client: c,
		APIKey: apiKey,
	}
	resp.ResourceData = data
	resp.DataSourceData = data
}

func (p *IsletProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewVPCResource,
		NewFirewallRuleResource,
		NewVPCRouteResource,
		NewSandboxResource,
		NewWorkspaceResource,
		NewSecretResource,
		NewExecResource,
		NewWorkspaceFileResource,
		NewSandboxFileResource,
	}
}

func (p *IsletProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewVPCDataSource,
		NewSandboxDataSource,
		NewWorkspaceDataSource,
		NewSecretDataSource,
	}
}

func resolveStringConfig(attr types.String, envKey, fallback string) string {
	if !attr.IsNull() {
		if v := strings.TrimSpace(attr.ValueString()); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
		return v
	}
	return fallback
}

func configureProviderData(raw any, diags *diag.Diagnostics) *ProviderData {
	if raw == nil {
		return nil
	}
	pd, ok := raw.(*ProviderData)
	if !ok {
		diags.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *provider.ProviderData, got: %T. Please report this issue to the provider developers.", raw),
		)
		return nil
	}
	return pd
}

func isNotFound(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.IsNotFound()
}

func scrubDiagnosticError(diags *diag.Diagnostics, summary string, err error, secrets ...string) {
	detail := err.Error()
	for _, s := range secrets {
		detail = client.ScrubSecret(detail, s)
	}
	diags.AddError(summary, detail)
}

func stringOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func formatTime(t time.Time) types.String {
	if t.IsZero() {
		return types.StringNull()
	}
	return types.StringValue(t.UTC().Format(time.RFC3339Nano))
}

func splitVPCChildImportID(raw, kind string) (vpc, childID string, err error) {
	vpc, childID, ok := strings.Cut(raw, "/")
	if !ok || strings.TrimSpace(vpc) == "" || strings.TrimSpace(childID) == "" || strings.Contains(childID, "/") {
		return "", "", fmt.Errorf("expected %s import identifier in format <vpc>/<%s_id>, got %q", kind, kind, raw)
	}
	return vpc, childID, nil
}

func stringSliceToSet(ctx context.Context, values []string, prev types.Set) (types.Set, diag.Diagnostics) {
	if len(values) == 0 {
		if !prev.IsNull() && !prev.IsUnknown() && len(prev.Elements()) == 0 {
			return types.SetValueFrom(ctx, types.StringType, []string{})
		}
		return types.SetNull(types.StringType), nil
	}
	return types.SetValueFrom(ctx, types.StringType, values)
}

func validateCanonicalIPv4CIDR(raw string) error {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.IsValid() {
		return fmt.Errorf("expected a valid IPv4 CIDR prefix, got %q", raw)
	}
	if !p.Addr().Is4() {
		return fmt.Errorf("expected an IPv4 CIDR prefix; IPv6 CIDR %q is not yet supported by the islet.sh API", raw)
	}
	masked := p.Masked()
	if p != masked {
		return fmt.Errorf("CIDR prefix %q has host bits set; use canonical form %q", raw, masked.String())
	}
	return nil
}

type cidrValidator struct{}

func (v cidrValidator) Description(_ context.Context) string {
	return "value must be a canonical IPv4 CIDR prefix (no host bits set)"
}

func (v cidrValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v cidrValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := validateCanonicalIPv4CIDR(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid CIDR prefix",
			err.Error(),
		)
	}
}

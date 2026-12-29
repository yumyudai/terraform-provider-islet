package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

var (
	_ datasource.DataSource                   = &vpcDataSource{}
	_ datasource.DataSourceWithConfigure      = &vpcDataSource{}
	_ datasource.DataSourceWithValidateConfig = &vpcDataSource{}

	_ datasource.DataSource              = &sandboxDataSource{}
	_ datasource.DataSourceWithConfigure = &sandboxDataSource{}

	_ datasource.DataSource                   = &workspaceDataSource{}
	_ datasource.DataSourceWithConfigure      = &workspaceDataSource{}
	_ datasource.DataSourceWithValidateConfig = &workspaceDataSource{}

	_ datasource.DataSource                   = &secretDataSource{}
	_ datasource.DataSourceWithConfigure      = &secretDataSource{}
	_ datasource.DataSourceWithValidateConfig = &secretDataSource{}
)

func validateExactlyOneOfIDOrName(id, name types.String, kind string, diags *diag.Diagnostics) {
	hasID := !id.IsNull()
	hasName := !name.IsNull()
	switch {
	case !hasID && !hasName:
		diags.AddError(
			fmt.Sprintf("Missing %s lookup attribute", kind),
			"Exactly one of `id` or `name` must be specified.",
		)
	case hasID && hasName:
		diags.AddError(
			fmt.Sprintf("Conflicting %s lookup attributes", kind),
			"Only one of `id` or `name` may be specified.",
		)
	}
}

// --- data.islet_vpc ---

type vpcDataSource struct {
	data *ProviderData
}

type vpcDataSourceModel struct {
	ID        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	CIDR      types.String `tfsdk:"cidr"`
	IPv6CIDR  types.String `tfsdk:"ipv6_cidr"`
	IsDefault types.Bool   `tfsdk:"is_default"`
	CreatedAt types.String `tfsdk:"created_at"`
	UpdatedAt types.String `tfsdk:"updated_at"`
}

// NewVPCDataSource returns a new islet_vpc data source instance.
func NewVPCDataSource() datasource.DataSource {
	return &vpcDataSource{}
}

func (d *vpcDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vpc"
}

func (d *vpcDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up an existing islet.sh VPC by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "UUID of the VPC. Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Name of the VPC (for example `\"default\"`). Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"cidr": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Assigned IPv4 `/24` CIDR block for the VPC.",
			},
			"ipv6_cidr": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Assigned IPv6 CIDR block for the VPC, when available.",
			},
			"is_default": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether this is the account's default VPC.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the VPC was created.",
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the VPC was last updated.",
			},
		},
	}
}

func (d *vpcDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (d *vpcDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	var config vpcDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateExactlyOneOfIDOrName(config.ID, config.Name, "VPC", &resp.Diagnostics)
}

func (d *vpcDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config vpcDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	lookupByID := !config.ID.IsNull()
	ref := config.Name.ValueString()
	if lookupByID {
		ref = config.ID.ValueString()
	}

	vpc, err := d.data.Client.GetVPC(ctx, ref)
	if err != nil {
		if isNotFound(err) {
			resp.Diagnostics.AddError("VPC not found", fmt.Sprintf("VPC %q was not found.", ref))
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet VPC", err, d.data.APIKey)
		return
	}
	if lookupByID && vpc.ID != ref {
		resp.Diagnostics.AddError("VPC not found", fmt.Sprintf("No VPC found with id %q.", ref))
		return
	}
	if !lookupByID && vpc.Name != ref {
		resp.Diagnostics.AddError("VPC not found", fmt.Sprintf("No VPC found with name %q.", ref))
		return
	}

	config.ID = types.StringValue(vpc.ID)
	config.Name = types.StringValue(vpc.Name)
	config.CIDR = types.StringValue(vpc.CIDR)
	config.IPv6CIDR = stringOrNull(vpc.IPv6CIDR)
	config.IsDefault = types.BoolValue(vpc.IsDefault)
	config.CreatedAt = formatTime(vpc.CreatedAt)
	config.UpdatedAt = formatTime(vpc.UpdatedAt)

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

// --- data.islet_sandbox ---

type sandboxDataSource struct {
	data *ProviderData
}

type sandboxDataSourceModel struct {
	ID            types.String `tfsdk:"id"`
	Slug          types.String `tfsdk:"slug"`
	VPCID         types.String `tfsdk:"vpc_id"`
	VPCName       types.String `tfsdk:"vpc_name"`
	Status        types.String `tfsdk:"status"`
	InternalIP    types.String `tfsdk:"internal_ip"`
	InternalIPv6  types.String `tfsdk:"internal_ipv6"`
	OCIDigest     types.String `tfsdk:"oci_digest"`
	Tags          types.Set    `tfsdk:"tags"`
	PortExposures types.List   `tfsdk:"port_exposures"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// NewSandboxDataSource returns a new islet_sandbox data source instance.
func NewSandboxDataSource() datasource.DataSource {
	return &sandboxDataSource{}
}

func (d *sandboxDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sandbox"
}

func (d *sandboxDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up an existing islet.sh sandbox by `slug` without waking suspended sandboxes.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the sandbox.",
			},
			"slug": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Unique slug of the sandbox to look up.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"vpc_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the VPC containing the sandbox.",
			},
			"vpc_name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Name of the VPC containing the sandbox.",
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current runtime status of the sandbox.",
			},
			"internal_ip": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Private IPv4 address assigned to the sandbox inside its VPC.",
			},
			"internal_ipv6": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Private IPv6 address assigned to the sandbox, when available.",
			},
			"oci_digest": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resolved OCI image digest reported by the runtime.",
			},
			"tags": schema.SetAttribute{
				ElementType:         types.StringType,
				Computed:            true,
				MarkdownDescription: "Set of tags assigned to the sandbox.",
			},
			"port_exposures": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Active public port exposures reported by the API, sorted by port number.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							Computed:            true,
							MarkdownDescription: "UUID of the port exposure.",
						},
						"port": schema.Int64Attribute{
							Computed:            true,
							MarkdownDescription: "Exposed TCP port number.",
						},
						"is_primary": schema.BoolAttribute{
							Computed:            true,
							MarkdownDescription: "Whether this port is the primary exposure.",
						},
						"url": schema.StringAttribute{
							Computed:            true,
							MarkdownDescription: "Public URL serving this exposed port.",
						},
					},
				},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the sandbox was created.",
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the sandbox was last updated.",
			},
		},
	}
}

func (d *sandboxDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (d *sandboxDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config sandboxDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	slug := config.Slug.ValueString()
	sb, err := d.data.Client.GetSandbox(ctx, slug)
	if err != nil {
		if isNotFound(err) {
			resp.Diagnostics.AddError("Sandbox not found", fmt.Sprintf("Sandbox %q was not found.", slug))
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet sandbox", err, d.data.APIKey)
		return
	}

	tags, tagDiags := stringSliceToSet(ctx, sb.Tags, types.SetNull(types.StringType))
	resp.Diagnostics.Append(tagDiags...)
	_, exposures, expDiags := portExposuresToTF(ctx, sb.PortExposures, types.SetNull(sandboxPortObjectType))
	resp.Diagnostics.Append(expDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	config.ID = types.StringValue(sb.ID)
	config.Slug = types.StringValue(sb.Slug)
	config.VPCID = types.StringValue(sb.VPCID)
	config.VPCName = stringOrNull(sb.VPCName)
	config.Status = types.StringValue(sb.Status)
	config.InternalIP = stringOrNull(sb.InternalIP)
	config.InternalIPv6 = stringOrNull(sb.InternalIPv6)
	config.OCIDigest = stringOrNull(sb.OCIDigest)
	config.Tags = tags
	config.PortExposures = exposures
	config.CreatedAt = formatTime(sb.CreatedAt)
	config.UpdatedAt = formatTime(sb.UpdatedAt)

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

// --- data.islet_workspace ---

type workspaceDataSource struct {
	data *ProviderData
}

type workspaceDataSourceModel struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	CapacityLimitBytes types.Int64  `tfsdk:"capacity_limit_bytes"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// NewWorkspaceDataSource returns a new islet_workspace data source instance.
func NewWorkspaceDataSource() datasource.DataSource {
	return &workspaceDataSource{}
}

func (d *workspaceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workspace"
}

func (d *workspaceDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up an existing islet.sh workspace by `id` or `name`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "UUID of the workspace. Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Name of the workspace. Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"capacity_limit_bytes": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Maximum storage capacity of the workspace in bytes.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the workspace was created.",
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the workspace was last updated.",
			},
		},
	}
}

func (d *workspaceDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (d *workspaceDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	var config workspaceDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateExactlyOneOfIDOrName(config.ID, config.Name, "workspace", &resp.Diagnostics)
}

func (d *workspaceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config workspaceDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var ws *client.Workspace
	if !config.ID.IsNull() {
		id := config.ID.ValueString()
		found, err := d.data.Client.GetWorkspace(ctx, id)
		if err != nil {
			if isNotFound(err) {
				resp.Diagnostics.AddError("Workspace not found", fmt.Sprintf("Workspace %q was not found.", id))
				return
			}
			scrubDiagnosticError(&resp.Diagnostics, "Error reading islet workspace", err, d.data.APIKey)
			return
		}
		ws = found
	} else {
		name := config.Name.ValueString()
		list, err := d.data.Client.ListWorkspaces(ctx)
		if err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error listing islet workspaces", err, d.data.APIKey)
			return
		}
		var matches []client.Workspace
		for _, item := range list {
			if item.Name == name {
				matches = append(matches, item)
			}
		}
		switch len(matches) {
		case 0:
			resp.Diagnostics.AddError("Workspace not found", fmt.Sprintf("No workspace found with name %q.", name))
			return
		case 1:
			ws = &matches[0]
		default:
			resp.Diagnostics.AddError("Multiple workspaces matched name", fmt.Sprintf("Found %d workspaces named %q; look up by `id` instead.", len(matches), name))
			return
		}
	}

	config.ID = types.StringValue(ws.ID)
	config.Name = types.StringValue(ws.Name)
	config.CapacityLimitBytes = types.Int64Value(ws.CapacityLimitBytes)
	config.CreatedAt = formatTime(ws.CreatedAt)
	config.UpdatedAt = formatTime(ws.UpdatedAt)

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

// --- data.islet_secret ---

type secretDataSource struct {
	data *ProviderData
}

type secretDataSourceModel struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	SecretVersion types.Int64  `tfsdk:"secret_version"`
	CreatedAt     types.String `tfsdk:"created_at"`
	UpdatedAt     types.String `tfsdk:"updated_at"`
}

// NewSecretDataSource returns a new islet_secret data source instance.
func NewSecretDataSource() datasource.DataSource {
	return &secretDataSource{}
}

func (d *secretDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secret"
}

func (d *secretDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up metadata for an existing islet.sh secret by `id` or `name` (secret values are never returned by the API).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "UUID of the secret. Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Environment variable name of the secret. Exactly one of `id` or `name` must be specified.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"secret_version": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Monotonic version counter incremented each time the secret value is updated.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the secret was created.",
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the secret was last updated.",
			},
		},
	}
}

func (d *secretDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (d *secretDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	var config secretDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateExactlyOneOfIDOrName(config.ID, config.Name, "secret", &resp.Diagnostics)
}

func (d *secretDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config secretDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var sec *client.Secret
	if !config.ID.IsNull() {
		id := config.ID.ValueString()
		found, err := d.data.Client.GetSecret(ctx, id)
		if err != nil {
			if isNotFound(err) {
				resp.Diagnostics.AddError("Secret not found", fmt.Sprintf("Secret %q was not found.", id))
				return
			}
			scrubDiagnosticError(&resp.Diagnostics, "Error reading islet secret", err, d.data.APIKey)
			return
		}
		sec = found
	} else {
		name := config.Name.ValueString()
		list, err := d.data.Client.ListSecrets(ctx)
		if err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error listing islet secrets", err, d.data.APIKey)
			return
		}
		var matches []client.Secret
		for _, item := range list {
			if item.Name == name {
				matches = append(matches, item)
			}
		}
		switch len(matches) {
		case 0:
			resp.Diagnostics.AddError("Secret not found", fmt.Sprintf("No secret found with name %q.", name))
			return
		case 1:
			sec = &matches[0]
		default:
			resp.Diagnostics.AddError("Multiple secrets matched name", fmt.Sprintf("Found %d secrets named %q; look up by `id` instead.", len(matches), name))
			return
		}
	}

	config.ID = types.StringValue(sec.ID)
	config.Name = types.StringValue(sec.Name)
	config.SecretVersion = types.Int64Value(int64(sec.SecretVersion))
	config.CreatedAt = formatTime(sec.CreatedAt)
	config.UpdatedAt = formatTime(sec.UpdatedAt)

	resp.Diagnostics.Append(resp.State.Set(ctx, &config)...)
}

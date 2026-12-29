package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

var (
	_ resource.Resource                = &vpcResource{}
	_ resource.ResourceWithConfigure   = &vpcResource{}
	_ resource.ResourceWithImportState = &vpcResource{}
)

type vpcResource struct {
	data *ProviderData
}

type vpcResourceModel struct {
	ID        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	CIDR      types.String `tfsdk:"cidr"`
	IPv6CIDR  types.String `tfsdk:"ipv6_cidr"`
	IsDefault types.Bool   `tfsdk:"is_default"`
	CreatedAt types.String `tfsdk:"created_at"`
	UpdatedAt types.String `tfsdk:"updated_at"`
}

// NewVPCResource returns a new islet_vpc resource instance.
func NewVPCResource() resource.Resource {
	return &vpcResource{}
}

func (r *vpcResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vpc"
}

func (r *vpcResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages an isolated per-user `/24` VPC in islet.sh. Firewall rules and custom routes are managed separately via `islet_firewall_rule` and `islet_vpc_route`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the VPC.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Unique name of the VPC. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"cidr": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Allocated IPv4 `/24` CIDR block for the VPC.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"ipv6_cidr": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Allocated IPv6 CIDR block for the VPC, when assigned.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"is_default": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether this is the account's default VPC.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the VPC was created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the VPC was last updated.",
			},
		},
	}
}

func (r *vpcResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *vpcResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan vpcResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vpc, err := r.data.Client.CreateVPC(ctx, client.CreateVPCRequest{
		Name: plan.Name.ValueString(),
	})
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error creating islet VPC", err, r.data.APIKey)
		return
	}

	state := vpcResourceModel{
		ID:        types.StringValue(vpc.ID),
		Name:      types.StringValue(vpc.Name),
		CIDR:      types.StringValue(vpc.CIDR),
		IPv6CIDR:  stringOrNull(vpc.IPv6CIDR),
		IsDefault: types.BoolValue(vpc.IsDefault),
		CreatedAt: formatTime(vpc.CreatedAt),
		UpdatedAt: formatTime(vpc.UpdatedAt),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vpcResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state vpcResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vpc, err := r.data.Client.GetVPC(ctx, state.ID.ValueString())
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet VPC", err, r.data.APIKey)
		return
	}

	state = vpcResourceModel{
		ID:        types.StringValue(vpc.ID),
		Name:      types.StringValue(vpc.Name),
		CIDR:      types.StringValue(vpc.CIDR),
		IPv6CIDR:  stringOrNull(vpc.IPv6CIDR),
		IsDefault: types.BoolValue(vpc.IsDefault),
		CreatedAt: formatTime(vpc.CreatedAt),
		UpdatedAt: formatTime(vpc.UpdatedAt),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vpcResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError(
		"In-place VPC update not supported",
		"islet_vpc does not support in-place updates. Changing `name` replaces the VPC.",
	)
}

func (r *vpcResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state vpcResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.data.Client.DeleteVPC(ctx, state.ID.ValueString()); err != nil && !isNotFound(err) {
		scrubDiagnosticError(&resp.Diagnostics, "Error deleting islet VPC", err, r.data.APIKey)
	}
}

func (r *vpcResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

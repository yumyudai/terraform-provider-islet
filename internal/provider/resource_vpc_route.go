package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

var (
	_ resource.Resource                = &vpcRouteResource{}
	_ resource.ResourceWithConfigure   = &vpcRouteResource{}
	_ resource.ResourceWithImportState = &vpcRouteResource{}
)

type vpcRouteResource struct {
	data *ProviderData
}

type vpcRouteResourceModel struct {
	ID                 types.String `tfsdk:"id"`
	VPC                types.String `tfsdk:"vpc"`
	VPCID              types.String `tfsdk:"vpc_id"`
	Name               types.String `tfsdk:"name"`
	DestinationCIDR    types.String `tfsdk:"destination_cidr"`
	NextHopSandbox     types.String `tfsdk:"next_hop_sandbox"`
	NextHopSandboxID   types.String `tfsdk:"next_hop_sandbox_id"`
	NextHopSandboxSlug types.String `tfsdk:"next_hop_sandbox_slug"`
	NextHopStatus      types.String `tfsdk:"next_hop_status"`
	SourceTags         types.Set    `tfsdk:"source_tags"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UpdatedAt          types.String `tfsdk:"updated_at"`
}

// NewVPCRouteResource returns a new islet_vpc_route resource instance.
func NewVPCRouteResource() resource.Resource {
	return &vpcRouteResource{}
}

func (r *vpcRouteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vpc_route"
}

func (r *vpcRouteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a custom policy route inside an islet.sh VPC, forwarding matching traffic to a next-hop sandbox. Import using `<vpc>/<route_id>`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the route.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"vpc": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name or UUID of the owning VPC. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"vpc_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the owning VPC.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Optional human-readable name for the route.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"destination_cidr": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Destination canonical IPv4 CIDR prefix matched by this route (no host bits set; IPv6 is not yet supported by the API).",
				Validators: []validator.String{
					cidrValidator{},
				},
			},
			"next_hop_sandbox": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Slug or UUID of the next-hop sandbox inside the owning VPC.",
			},
			"next_hop_sandbox_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the resolved next-hop sandbox.",
			},
			"next_hop_sandbox_slug": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Slug of the resolved next-hop sandbox.",
			},
			"next_hop_status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current runtime status of the next-hop sandbox.",
			},
			"source_tags": schema.SetAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Optional set of source sandbox tags to scope this route to.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the route was created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the route was last updated.",
			},
		},
	}
}

func (r *vpcRouteResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *vpcRouteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan vpcRouteResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	input, diags := vpcRouteInputFromModel(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	route, err := r.data.Client.CreateVPCRoute(ctx, plan.VPC.ValueString(), input)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error creating islet VPC route", err, r.data.APIKey)
		return
	}

	state, diags := vpcRouteModelFromAPI(ctx, *route, plan.VPC.ValueString(), &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vpcRouteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state vpcRouteResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vpcRef := state.VPC.ValueString()
	routes, err := r.data.Client.ListVPCRoutes(ctx, vpcRef)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet VPC routes", err, r.data.APIKey)
		return
	}

	targetID := state.ID.ValueString()
	var found *client.VPCRoute
	for i := range routes {
		if routes[i].ID == targetID {
			found = &routes[i]
			break
		}
	}
	if found == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	updated, diags := vpcRouteModelFromAPI(ctx, *found, vpcRef, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *vpcRouteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan vpcRouteResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	input, diags := vpcRouteInputFromModel(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	route, err := r.data.Client.UpdateVPCRoute(ctx, plan.VPC.ValueString(), plan.ID.ValueString(), input)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error updating islet VPC route", err, r.data.APIKey)
		return
	}

	state, diags := vpcRouteModelFromAPI(ctx, *route, plan.VPC.ValueString(), &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vpcRouteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state vpcRouteResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.data.Client.DeleteVPCRoute(ctx, state.VPC.ValueString(), state.ID.ValueString())
	if err != nil && !isNotFound(err) {
		scrubDiagnosticError(&resp.Diagnostics, "Error deleting islet VPC route", err, r.data.APIKey)
	}
}

func (r *vpcRouteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	vpc, routeID, err := splitVPCChildImportID(req.ID, "VPC route")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import identifier", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vpc"), vpc)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), routeID)...)
}

func vpcRouteInputFromModel(ctx context.Context, m vpcRouteResourceModel) (client.VPCRouteInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	var tags []string
	if !m.SourceTags.IsNull() && !m.SourceTags.IsUnknown() {
		diags.Append(m.SourceTags.ElementsAs(ctx, &tags, false)...)
	}
	if diags.HasError() {
		return client.VPCRouteInput{}, diags
	}
	return client.VPCRouteInput{
		Name:            m.Name.ValueString(),
		DestinationCIDR: m.DestinationCIDR.ValueString(),
		NextHopSandbox:  m.NextHopSandbox.ValueString(),
		SourceTags:      tags,
	}, diags
}

func vpcRouteModelFromAPI(ctx context.Context, route client.VPCRoute, vpcRef string, prev *vpcRouteResourceModel) (vpcRouteResourceModel, diag.Diagnostics) {
	var prevTags types.Set
	nextHop := route.NextHopSandboxSlug
	if nextHop == "" {
		nextHop = route.NextHopSandboxID
	}
	if prev != nil {
		prevTags = prev.SourceTags
		if !prev.NextHopSandbox.IsNull() && !prev.NextHopSandbox.IsUnknown() {
			p := prev.NextHopSandbox.ValueString()
			if p == route.NextHopSandboxSlug || p == route.NextHopSandboxID {
				nextHop = p
			}
		}
	}

	sourceTags, diags := stringSliceToSet(ctx, route.SourceTags, prevTags)
	return vpcRouteResourceModel{
		ID:                 types.StringValue(route.ID),
		VPC:                types.StringValue(vpcRef),
		VPCID:              types.StringValue(route.VPCID),
		Name:               types.StringValue(route.Name),
		DestinationCIDR:    types.StringValue(route.DestinationCIDR),
		NextHopSandbox:     types.StringValue(nextHop),
		NextHopSandboxID:   types.StringValue(route.NextHopSandboxID),
		NextHopSandboxSlug: stringOrNull(route.NextHopSandboxSlug),
		NextHopStatus:      stringOrNull(route.NextHopStatus),
		SourceTags:         sourceTags,
		CreatedAt:          formatTime(route.CreatedAt),
		UpdatedAt:          formatTime(route.UpdatedAt),
	}, diags
}

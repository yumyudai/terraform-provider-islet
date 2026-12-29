package provider

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

var (
	_ resource.Resource                = &firewallRuleResource{}
	_ resource.ResourceWithConfigure   = &firewallRuleResource{}
	_ resource.ResourceWithImportState = &firewallRuleResource{}
)

type firewallRuleResource struct {
	data *ProviderData
}

type firewallEndpointModel struct {
	Self    types.Bool   `tfsdk:"self"`
	Tag     types.String `tfsdk:"tag"`
	Sandbox types.String `tfsdk:"sandbox"`
	CIDR    types.String `tfsdk:"cidr"`
	Public  types.Bool   `tfsdk:"public"`
}

type firewallRuleResourceModel struct {
	ID          types.String           `tfsdk:"id"`
	VPC         types.String           `tfsdk:"vpc"`
	VPCID       types.String           `tfsdk:"vpc_id"`
	Name        types.String           `tfsdk:"name"`
	Priority    types.Int64            `tfsdk:"priority"`
	Action      types.String           `tfsdk:"action"`
	Protocol    types.String           `tfsdk:"protocol"`
	Ports       types.Set              `tfsdk:"ports"`
	Source      *firewallEndpointModel `tfsdk:"source"`
	Destination *firewallEndpointModel `tfsdk:"destination"`
	CreatedAt   types.String           `tfsdk:"created_at"`
	UpdatedAt   types.String           `tfsdk:"updated_at"`
}

// NewFirewallRuleResource returns a new islet_firewall_rule resource instance.
func NewFirewallRuleResource() resource.Resource {
	return &firewallRuleResource{}
}

func firewallEndpointSchema(side string) schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Required:            true,
		MarkdownDescription: fmt.Sprintf("%s endpoint selector. Specify at most one of `self`, `sandbox`, `cidr`, or `public`; `tag` may only be combined with `self` (or used alone, which implies `self`).", side),
		Validators: []validator.Object{
			firewallEndpointValidator{},
		},
		Attributes: map[string]schema.Attribute{
			"self": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Match sandboxes belonging to the owning VPC.",
			},
			"tag": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Restrict `self` matching to sandboxes carrying this tag. Cannot be combined with `sandbox`, `cidr`, or `public`.",
			},
			"sandbox": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Match a specific sandbox in the owning VPC by slug or UUID.",
			},
			"cidr": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Match a canonical IPv4 CIDR prefix (no host bits set; IPv6 is not yet supported by the API).",
			},
			"public": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Match public internet traffic.",
			},
		},
	}
}

func (r *firewallRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_rule"
}

func (r *firewallRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a prioritized L3/L4 firewall rule inside an islet.sh VPC. Import using `<vpc>/<rule_id>`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the firewall rule.",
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
				MarkdownDescription: "Optional human-readable name for the firewall rule.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"priority": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Rule evaluation priority (`1` to `65535`; lower numbers are evaluated first).",
				Validators: []validator.Int64{
					int64validator.Between(1, 65535),
				},
			},
			"action": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Rule action: `allow` or `deny`.",
				Validators: []validator.String{
					stringvalidator.OneOf("allow", "deny"),
				},
			},
			"protocol": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("any"),
				MarkdownDescription: "L4 protocol to match: `any`, `tcp`, `udp`, or `icmp`. Defaults to `any`.",
				Validators: []validator.String{
					stringvalidator.OneOf("any", "tcp", "udp", "icmp"),
				},
			},
			"ports": schema.SetAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Set of destination ports or inclusive ranges (e.g. `[\"80\", \"443\", \"30000-32767\"]`).",
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(portSpecValidator{}),
				},
			},
			"source":      firewallEndpointSchema("Source"),
			"destination": firewallEndpointSchema("Destination"),
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the rule was created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the rule was last updated.",
			},
		},
	}
}

func (r *firewallRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *firewallRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan firewallRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	input, diags := firewallRuleInputFromModel(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.data.Client.CreateFirewallRule(ctx, plan.VPC.ValueString(), input)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error creating islet firewall rule", err, r.data.APIKey)
		return
	}

	state, diags := firewallRuleModelFromAPI(ctx, *rule, plan.VPC.ValueString(), &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *firewallRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state firewallRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vpcRef := state.VPC.ValueString()
	rules, err := r.data.Client.ListFirewallRules(ctx, vpcRef)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet firewall rules", err, r.data.APIKey)
		return
	}

	targetID := state.ID.ValueString()
	var found *client.FirewallRule
	for i := range rules {
		if rules[i].ID == targetID {
			found = &rules[i]
			break
		}
	}
	if found == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	updated, diags := firewallRuleModelFromAPI(ctx, *found, vpcRef, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *firewallRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan firewallRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	input, diags := firewallRuleInputFromModel(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.data.Client.UpdateFirewallRule(ctx, plan.VPC.ValueString(), plan.ID.ValueString(), input)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error updating islet firewall rule", err, r.data.APIKey)
		return
	}

	state, diags := firewallRuleModelFromAPI(ctx, *rule, plan.VPC.ValueString(), &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *firewallRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state firewallRuleResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.data.Client.DeleteFirewallRule(ctx, state.VPC.ValueString(), state.ID.ValueString())
	if err != nil && !isNotFound(err) {
		scrubDiagnosticError(&resp.Diagnostics, "Error deleting islet firewall rule", err, r.data.APIKey)
	}
}

func (r *firewallRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	vpc, ruleID, err := splitVPCChildImportID(req.ID, "firewall rule")
	if err != nil {
		resp.Diagnostics.AddError("Invalid import identifier", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vpc"), vpc)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ruleID)...)
}

func firewallRuleInputFromModel(ctx context.Context, m firewallRuleResourceModel) (client.FirewallRuleInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	var ports []string
	if !m.Ports.IsNull() && !m.Ports.IsUnknown() {
		diags.Append(m.Ports.ElementsAs(ctx, &ports, false)...)
	}
	if diags.HasError() {
		return client.FirewallRuleInput{}, diags
	}
	if m.Source == nil || m.Destination == nil {
		diags.AddError("Missing endpoint", "Both `source` and `destination` must be specified.")
		return client.FirewallRuleInput{}, diags
	}

	return client.FirewallRuleInput{
		Name:        m.Name.ValueString(),
		Priority:    int(m.Priority.ValueInt64()),
		Action:      m.Action.ValueString(),
		Protocol:    m.Protocol.ValueString(),
		Ports:       ports,
		Source:      endpointInputFromModel(*m.Source),
		Destination: endpointInputFromModel(*m.Destination),
	}, diags
}

func endpointInputFromModel(m firewallEndpointModel) client.FirewallEndpointInput {
	return client.FirewallEndpointInput{
		Self:    m.Self.ValueBool(),
		Tag:     m.Tag.ValueString(),
		Sandbox: m.Sandbox.ValueString(),
		CIDR:    m.CIDR.ValueString(),
		Public:  m.Public.ValueBool(),
	}
}

func firewallRuleModelFromAPI(ctx context.Context, rule client.FirewallRule, vpcRef string, prev *firewallRuleResourceModel) (firewallRuleResourceModel, diag.Diagnostics) {
	var prevPorts types.Set
	var prevSrc, prevDst *firewallEndpointModel
	if prev != nil {
		prevPorts = prev.Ports
		prevSrc = prev.Source
		prevDst = prev.Destination
	}

	portStrings := make([]string, len(rule.Ports))
	for i, pr := range rule.Ports {
		if pr.Start == pr.End {
			portStrings[i] = strconv.Itoa(pr.Start)
		} else {
			portStrings[i] = fmt.Sprintf("%d-%d", pr.Start, pr.End)
		}
	}
	portsSet, diags := stringSliceToSet(ctx, portStrings, prevPorts)

	src := endpointModelFromAPI(rule.Source, prevSrc)
	dst := endpointModelFromAPI(rule.Destination, prevDst)

	return firewallRuleResourceModel{
		ID:          types.StringValue(rule.ID),
		VPC:         types.StringValue(vpcRef),
		VPCID:       types.StringValue(rule.VPCID),
		Name:        types.StringValue(rule.Name),
		Priority:    types.Int64Value(int64(rule.Priority)),
		Action:      types.StringValue(rule.Action),
		Protocol:    types.StringValue(rule.Protocol),
		Ports:       portsSet,
		Source:      &src,
		Destination: &dst,
		CreatedAt:   formatTime(rule.CreatedAt),
		UpdatedAt:   formatTime(rule.UpdatedAt),
	}, diags
}

func endpointModelFromAPI(ep client.FirewallEndpoint, prev *firewallEndpointModel) firewallEndpointModel {
	switch {
	case ep.Public:
		return firewallEndpointModel{Public: types.BoolValue(true)}
	case ep.CIDR != "":
		return firewallEndpointModel{CIDR: types.StringValue(ep.CIDR)}
	case ep.SandboxID != "" || ep.SandboxSlug != "":
		sb := ep.SandboxSlug
		if sb == "" {
			sb = ep.SandboxID
		}
		if prev != nil && !prev.Sandbox.IsNull() && !prev.Sandbox.IsUnknown() {
			p := prev.Sandbox.ValueString()
			if p == ep.SandboxSlug || p == ep.SandboxID {
				sb = p
			}
		}
		return firewallEndpointModel{Sandbox: types.StringValue(sb)}
	default:
		out := firewallEndpointModel{}
		if ep.Tag != "" {
			out.Tag = types.StringValue(ep.Tag)
		}
		if ep.Self {
			if prev != nil && prev.Self.IsNull() {
				out.Self = types.BoolNull()
			} else {
				out.Self = types.BoolValue(true)
			}
		}
		return out
	}
}

type firewallEndpointValidator struct{}

func (v firewallEndpointValidator) Description(_ context.Context) string {
	return "endpoint must specify at most one of self, sandbox, cidr, or public; tag may only be combined with self"
}

func (v firewallEndpointValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v firewallEndpointValidator) ValidateObject(_ context.Context, req validator.ObjectRequest, resp *validator.ObjectResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	attrs := req.ConfigValue.Attributes()

	boolTrue := func(name string) bool {
		a, ok := attrs[name].(types.Bool)
		if !ok || a.IsNull() || a.IsUnknown() {
			return false
		}
		if !a.ValueBool() {
			resp.Diagnostics.AddAttributeError(
				req.Path.AtName(name),
				"Unsupported false endpoint selector",
				fmt.Sprintf("Omit `%s` instead of setting it to `false`; the islet.sh API does not support negated endpoint selectors.", name),
			)
			return false
		}
		return true
	}
	strNonEmpty := func(name string) (string, bool) {
		a, ok := attrs[name].(types.String)
		if !ok || a.IsNull() || a.IsUnknown() {
			return "", false
		}
		s := a.ValueString()
		if s == "" {
			resp.Diagnostics.AddAttributeError(
				req.Path.AtName(name),
				"Empty firewall endpoint selector",
				fmt.Sprintf("Omit `%s` instead of setting it to an empty string.", name),
			)
			return "", false
		}
		return s, true
	}

	hasSelf := boolTrue("self")
	hasPublic := boolTrue("public")
	_, hasSandbox := strNonEmpty("sandbox")
	cidrVal, hasCIDR := strNonEmpty("cidr")
	_, hasTag := strNonEmpty("tag")

	if hasCIDR {
		if err := validateCanonicalIPv4CIDR(cidrVal); err != nil {
			resp.Diagnostics.AddAttributeError(
				req.Path.AtName("cidr"),
				"Invalid CIDR prefix",
				err.Error(),
			)
		}
	}

	kinds := 0
	if hasSelf {
		kinds++
	}
	if hasSandbox {
		kinds++
	}
	if hasCIDR {
		kinds++
	}
	if hasPublic {
		kinds++
	}
	if kinds > 1 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Conflicting firewall endpoint selectors",
			"Endpoint must specify at most one of `self`, `sandbox`, `cidr`, or `public`.",
		)
	}
	if hasTag && (hasSandbox || hasCIDR || hasPublic) {
		resp.Diagnostics.AddAttributeError(
			req.Path.AtName("tag"),
			"Invalid firewall endpoint tag combination",
			"Endpoint `tag` can only be combined with `self` (cannot be combined with `sandbox`, `cidr`, or `public`).",
		)
	}
}

var canonicalPortSpecRe = regexp.MustCompile(`^[1-9][0-9]*(-[1-9][0-9]*)?$`)

type portSpecValidator struct{}

func (v portSpecValidator) Description(_ context.Context) string {
	return "port must be a canonical single port (1-65535) or inclusive range start-end with start < end"
}

func (v portSpecValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v portSpecValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	raw := req.ConfigValue.ValueString()
	if !canonicalPortSpecRe.MatchString(raw) {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid port specification",
			fmt.Sprintf("Expected canonical port (1-65535) or range start-end with 1 <= start < end <= 65535 (no leading zeros or '+'), got %q.", raw),
		)
		return
	}
	if startStr, endStr, ok := strings.Cut(raw, "-"); ok {
		start, err1 := strconv.Atoi(startStr)
		end, err2 := strconv.Atoi(endStr)
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
			resp.Diagnostics.AddAttributeError(
				req.Path,
				"Invalid port range",
				fmt.Sprintf("Expected port range start-end with 1 <= start < end <= 65535, got %q.", raw),
			)
		}
		return
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid port",
			fmt.Sprintf("Expected port between 1 and 65535, got %q.", raw),
		)
	}
}

package provider

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

const (
	defaultSandboxCreateTimeout = "5m"
	initialSandboxPollInterval  = 50 * time.Millisecond
	maxSandboxPollInterval      = 2 * time.Second
)

var (
	_ resource.Resource                   = &sandboxResource{}
	_ resource.ResourceWithConfigure      = &sandboxResource{}
	_ resource.ResourceWithValidateConfig = &sandboxResource{}
	_ resource.ResourceWithImportState    = &sandboxResource{}

	sandboxWorkspaceObjectType = types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"workspace_id": types.StringType,
			"mount_path":   types.StringType,
			"access_mode":  types.StringType,
		},
	}

	sandboxPortObjectType = types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"port":       types.Int64Type,
			"is_primary": types.BoolType,
		},
	}

	sandboxPortExposureObjectType = types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"id":         types.StringType,
			"port":       types.Int64Type,
			"is_primary": types.BoolType,
			"url":        types.StringType,
		},
	}
)

type sandboxResource struct {
	data *ProviderData
}

type sandboxWorkspaceModel struct {
	WorkspaceID types.String `tfsdk:"workspace_id"`
	MountPath   types.String `tfsdk:"mount_path"`
	AccessMode  types.String `tfsdk:"access_mode"`
}

type sandboxPortModel struct {
	Port      types.Int64 `tfsdk:"port"`
	IsPrimary types.Bool  `tfsdk:"is_primary"`
}

type sandboxPortExposureModel struct {
	ID        types.String `tfsdk:"id"`
	Port      types.Int64  `tfsdk:"port"`
	IsPrimary types.Bool   `tfsdk:"is_primary"`
	URL       types.String `tfsdk:"url"`
}

type sandboxResourceModel struct {
	ID                   types.String `tfsdk:"id"`
	Slug                 types.String `tfsdk:"slug"`
	VPC                  types.String `tfsdk:"vpc"`
	VPCID                types.String `tfsdk:"vpc_id"`
	VPCName              types.String `tfsdk:"vpc_name"`
	OCIImage             types.String `tfsdk:"oci_image"`
	OCIDigest            types.String `tfsdk:"oci_digest"`
	RegistryCredentialID types.String `tfsdk:"registry_credential_id"`
	Cmd                  types.List   `tfsdk:"cmd"`
	Entrypoint           types.List   `tfsdk:"entrypoint"`
	Workdir              types.String `tfsdk:"workdir"`
	Env                  types.Map    `tfsdk:"env"`
	Mode                 types.String `tfsdk:"mode"`
	AlwaysOn             types.Bool   `tfsdk:"always_on"`
	TTLSeconds           types.Int64  `tfsdk:"ttl_seconds"`
	WarmIdleTimeoutSec   types.Int64  `tfsdk:"warm_idle_timeout_sec"`
	VCPU                 types.Int64  `tfsdk:"vcpu"`
	RAMMB                types.Int64  `tfsdk:"ram_mb"`
	DiskMB               types.Int64  `tfsdk:"disk_mb"`
	BandwidthUpMbps      types.Int64  `tfsdk:"bandwidth_up_mbps"`
	BandwidthDownMbps    types.Int64  `tfsdk:"bandwidth_down_mbps"`
	NestedContainers     types.Bool   `tfsdk:"nested_containers"`
	ContainerScratchMB   types.Int64  `tfsdk:"container_scratch_mb"`
	Workspaces           types.List   `tfsdk:"workspaces"`
	Tags                 types.Set    `tfsdk:"tags"`
	SecretIDs            types.Set    `tfsdk:"secret_ids"`
	Ports                types.Set    `tfsdk:"ports"`
	PortExposures        types.List   `tfsdk:"port_exposures"`
	WaitForRunning       types.Bool   `tfsdk:"wait_for_running"`
	CreateTimeout        types.String `tfsdk:"create_timeout"`
	Status               types.String `tfsdk:"status"`
	InternalIP           types.String `tfsdk:"internal_ip"`
	InternalIPv6         types.String `tfsdk:"internal_ipv6"`
	CreatedAt            types.String `tfsdk:"created_at"`
	UpdatedAt            types.String `tfsdk:"updated_at"`
}

// NewSandboxResource returns a new islet_sandbox resource instance.
func NewSandboxResource() resource.Resource {
	return &sandboxResource{}
}

func (r *sandboxResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sandbox"
}

func (r *sandboxResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a microVM sandbox in islet.sh. Tags, exposed ports, and bound secrets update in place; compute, image, network, and workspace settings replace the sandbox when changed. `status` is strictly read-only so no-op plans never wake suspended sandboxes. Import using `<slug>`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the sandbox.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"slug": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Unique slug for the sandbox. Auto-generated when omitted. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"vpc": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("default"),
				MarkdownDescription: "Name or UUID of the VPC to launch the sandbox in. Defaults to `default`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"vpc_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "UUID of the VPC containing the sandbox.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"vpc_name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Name of the VPC containing the sandbox.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"oci_image": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "OCI container image reference used as the sandbox rootfs. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"oci_digest": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resolved OCI image digest reported by the runtime.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseNonNullStateForUnknown(),
				},
			},
			"registry_credential_id": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional UUID of a stored registry credential used to pull private `oci_image` references. Changing this forces a new resource to be created. Because the API does not echo this value on `GET`, `Read` preserves the prior state value.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"cmd": schema.ListAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Optional command arguments overriding the image `CMD`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
			},
			"entrypoint": schema.ListAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Optional entrypoint overriding the image `ENTRYPOINT`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
			},
			"workdir": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional working directory inside the sandbox. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"env": schema.MapAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Non-sensitive environment variables injected into the sandbox. Use `islet_secret` and `secret_ids` for sensitive values. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
			},
			"mode": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("persistent"),
				MarkdownDescription: "Sandbox lifecycle mode: `persistent` or `ephemeral`. Defaults to `persistent`. Changing this forces a new resource to be created.",
				Validators: []validator.String{
					stringvalidator.OneOf("persistent", "ephemeral"),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"always_on": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Keep the sandbox running instead of auto-suspending when idle (persistent mode only). Defaults to `false`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"ttl_seconds": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Optional lifetime in seconds for `ephemeral` sandboxes. Changing this forces a new resource to be created. Because the API exposes `ttl_expires_at` rather than the original duration, `Read` preserves the prior state value.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
			},
			"warm_idle_timeout_sec": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Idle timeout in seconds before suspending a warm sandbox (must be at least `1`). Omit to use the server default. Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
			},
			"vcpu": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Number of virtual CPUs (`1` to `8`). Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(1, 8),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
			},
			"ram_mb": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Memory allocation in MiB (`1` to `16384`). Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(1, 16384),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
			},
			"disk_mb": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Root disk allocation in MiB (`1` to `102400`). Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(1, 102400),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
			},
			"bandwidth_up_mbps": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Outbound bandwidth cap in Mbps (`1` to `500`). Omit to use the server default. Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(1, 500),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
			},
			"bandwidth_down_mbps": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Inbound bandwidth cap in Mbps (`1` to `500`). Omit to use the server default. Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(1, 500),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
			},
			"nested_containers": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Enable nested container runtime support (e.g. Docker, containerd, k3s) inside the sandbox. Defaults to `false`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"container_scratch_mb": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Scratch volume size in MiB (`1` to `102400` when `nested_containers = true`; `0` is only valid when `nested_containers = false`). Omit to use the server default. Changing this forces a new resource to be created.",
				Validators: []validator.Int64{
					int64validator.Between(0, 102400),
				},
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
			},
			"workspaces": schema.ListNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Workspaces mounted into the sandbox via virtiofs. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.List{
					listplanmodifier.RequiresReplace(),
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"workspace_id": schema.StringAttribute{
							Required:            true,
							MarkdownDescription: "UUID of the workspace to mount.",
						},
						"mount_path": schema.StringAttribute{
							Optional:            true,
							Computed:            true,
							Default:             stringdefault.StaticString("/workspace"),
							MarkdownDescription: "Absolute mount path inside the sandbox. Defaults to `/workspace`.",
						},
						"access_mode": schema.StringAttribute{
							Optional:            true,
							Computed:            true,
							Default:             stringdefault.StaticString("rw"),
							MarkdownDescription: "Mount access mode: `rw` or `ro`. Defaults to `rw`.",
							Validators: []validator.String{
								stringvalidator.OneOf("rw", "ro"),
							},
						},
					},
				},
			},
			"tags": schema.SetAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Set of tags applied to the sandbox for firewall and route selectors. Updated in place via `PUT /v1/sandboxes/{slug}/tags`.",
			},
			"secret_ids": schema.SetAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Set of `islet_secret` UUIDs bound to the sandbox. Updated in place via `POST`/`DELETE /v1/sandboxes/{slug}/secrets/{secret_id}`. Plain env secrets take effect on cold start.",
			},
			"ports": schema.SetNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Public HTTP/WS port exposures managed in place via `POST`/`DELETE /v1/sandboxes/{slug}/ports`. At most one entry may set `is_primary = true`.",
				Validators: []validator.Set{
					sandboxPortsValidator{},
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"port": schema.Int64Attribute{
							Required:            true,
							MarkdownDescription: "TCP port inside the sandbox to expose publicly (`1` to `65535`).",
							Validators: []validator.Int64{
								int64validator.Between(1, 65535),
							},
						},
						"is_primary": schema.BoolAttribute{
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(false),
							MarkdownDescription: "Whether this port is served on the sandbox's root hostname (`https://<slug>.islet.run`). Defaults to `false`.",
						},
					},
				},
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
			"wait_for_running": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Wait for `status` to become `running` after creation when `POST /v1/sandboxes` initially returns `creating`. Defaults to `true`. Does not replace the sandbox when changed.",
			},
			"create_timeout": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultSandboxCreateTimeout),
				MarkdownDescription: "Maximum Go duration to wait for `running` status when `wait_for_running = true`. Defaults to `5m`. Does not replace the sandbox when changed.",
				Validators: []validator.String{
					positiveDurationValidator{},
				},
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current runtime status of the sandbox (read-only; refreshed on every `Read` without waking suspended sandboxes).",
			},
			"internal_ip": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Private IPv4 address assigned to the sandbox inside its VPC.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseNonNullStateForUnknown(),
				},
			},
			"internal_ipv6": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Private IPv6 address assigned to the sandbox, when available.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseNonNullStateForUnknown(),
				},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the sandbox was created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the sandbox was last updated.",
			},
		},
	}
}

func (r *sandboxResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *sandboxResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config sandboxResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !config.NestedContainers.IsNull() && !config.NestedContainers.IsUnknown() && config.NestedContainers.ValueBool() &&
		!config.ContainerScratchMB.IsNull() && !config.ContainerScratchMB.IsUnknown() && config.ContainerScratchMB.ValueInt64() == 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("container_scratch_mb"),
			"Invalid container_scratch_mb",
			"`container_scratch_mb` must be at least `1` when `nested_containers = true`; omit it to use the server default.",
		)
	}
}

func (r *sandboxResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sandboxResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createReq, diags := createSandboxRequestFromModel(ctx, plan)
	resp.Diagnostics.Append(diags...)
	ports, portDiags := portSpecsFromSet(ctx, plan.Ports)
	resp.Diagnostics.Append(portDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	sb, err := r.data.Client.CreateSandbox(ctx, createReq)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error creating islet sandbox", err, r.data.APIKey)
		return
	}

	if plan.WaitForRunning.ValueBool() {
		timeout, err := time.ParseDuration(plan.CreateTimeout.ValueString())
		if err != nil {
			persistPartialSandboxState(ctx, sb, &plan, &resp.State, &resp.Diagnostics)
			resp.Diagnostics.AddAttributeError(path.Root("create_timeout"), "Invalid create_timeout", err.Error())
			return
		}
		waited, err := r.waitForSandboxRunning(ctx, sb, timeout)
		if waited != nil {
			sb = waited
		}
		if err != nil {
			if !isNotFound(err) {
				persistPartialSandboxState(ctx, sb, &plan, &resp.State, &resp.Diagnostics)
			}
			scrubDiagnosticError(&resp.Diagnostics, "Error waiting for islet sandbox to reach running state", err, r.data.APIKey)
			return
		}
	}

	if len(ports) > 0 {
		if err := r.applyPortDiff(ctx, sb.Slug, nil, ports); err != nil {
			if refreshed, getErr := r.data.Client.GetSandbox(ctx, sb.Slug); getErr == nil {
				sb = refreshed
			} else if isNotFound(getErr) {
				sb = nil
			}
			persistPartialSandboxState(ctx, sb, &plan, &resp.State, &resp.Diagnostics)
			scrubDiagnosticError(&resp.Diagnostics, "Error exposing islet sandbox ports", err, r.data.APIKey)
			return
		}
		refreshed, err := r.data.Client.GetSandbox(ctx, sb.Slug)
		if err != nil {
			if !isNotFound(err) {
				persistPartialSandboxState(ctx, sb, &plan, &resp.State, &resp.Diagnostics)
			}
			scrubDiagnosticError(&resp.Diagnostics, "Error reading islet sandbox after exposing ports", err, r.data.APIKey)
			return
		}
		sb = refreshed
	}

	state, stateDiags := sandboxModelFromAPI(ctx, *sb, &plan)
	resp.Diagnostics.Append(stateDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func persistPartialSandboxState(ctx context.Context, sb *client.Sandbox, plan *sandboxResourceModel, state *tfsdk.State, diags *diag.Diagnostics) {
	if sb == nil {
		return
	}
	partial, d := sandboxModelFromAPI(ctx, *sb, plan)
	diags.Append(d...)
	if !d.HasError() {
		diags.Append(state.Set(ctx, &partial)...)
	}
}

func (r *sandboxResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state sandboxResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	sb, err := r.data.Client.GetSandbox(ctx, state.Slug.ValueString())
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet sandbox", err, r.data.APIKey)
		return
	}

	updated, diags := sandboxModelFromAPI(ctx, *sb, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *sandboxResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sandboxResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	slug := state.Slug.ValueString()

	if !plan.Tags.Equal(state.Tags) {
		tags := []string{}
		if !plan.Tags.IsNull() && !plan.Tags.IsUnknown() {
			resp.Diagnostics.Append(plan.Tags.ElementsAs(ctx, &tags, false)...)
			if resp.Diagnostics.HasError() {
				return
			}
		}
		if _, err := r.data.Client.UpdateSandboxTags(ctx, slug, tags); err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error updating islet sandbox tags", err, r.data.APIKey)
			return
		}
	}

	if !plan.SecretIDs.Equal(state.SecretIDs) {
		var curSecrets, desSecrets []string
		if !state.SecretIDs.IsNull() && !state.SecretIDs.IsUnknown() {
			resp.Diagnostics.Append(state.SecretIDs.ElementsAs(ctx, &curSecrets, false)...)
		}
		if !plan.SecretIDs.IsNull() && !plan.SecretIDs.IsUnknown() {
			resp.Diagnostics.Append(plan.SecretIDs.ElementsAs(ctx, &desSecrets, false)...)
		}
		if resp.Diagnostics.HasError() {
			return
		}
		if err := r.applySecretDiff(ctx, slug, curSecrets, desSecrets); err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error updating islet sandbox secrets", err, r.data.APIKey)
			return
		}
	}

	if !plan.Ports.Equal(state.Ports) {
		curPorts, curDiags := portSpecsFromSet(ctx, state.Ports)
		desPorts, desDiags := portSpecsFromSet(ctx, plan.Ports)
		resp.Diagnostics.Append(curDiags...)
		resp.Diagnostics.Append(desDiags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if err := r.applyPortDiff(ctx, slug, curPorts, desPorts); err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error updating islet sandbox ports", err, r.data.APIKey)
			return
		}
	}

	sb, err := r.data.Client.GetSandbox(ctx, slug)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet sandbox after update", err, r.data.APIKey)
		return
	}

	updated, diags := sandboxModelFromAPI(ctx, *sb, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *sandboxResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state sandboxResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.data.Client.DeleteSandbox(ctx, state.Slug.ValueString()); err != nil && !isNotFound(err) {
		scrubDiagnosticError(&resp.Diagnostics, "Error deleting islet sandbox", err, r.data.APIKey)
	}
}

func (r *sandboxResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("slug"), req, resp)
}

func (r *sandboxResource) waitForSandboxRunning(ctx context.Context, sb *client.Sandbox, timeout time.Duration) (*client.Sandbox, error) {
	check := func(cur *client.Sandbox) (done bool, err error) {
		switch cur.Status {
		case "running":
			return true, nil
		case "failed":
			return true, formatSandboxFailure(cur)
		case "creating", "starting", "pending":
			return false, nil
		default:
			return false, fmt.Errorf("sandbox %q entered unexpected status %q while waiting for running", cur.Slug, cur.Status)
		}
	}

	if done, err := check(sb); done || err != nil {
		return sb, err
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	delay := initialSandboxPollInterval
	lastStatus := sb.Status
	timer := time.NewTimer(delay)
	defer timer.Stop()

	for {
		select {
		case <-waitCtx.Done():
			return nil, fmt.Errorf("timed out after %s waiting for sandbox %q to reach running state (last status %q): %w", timeout, sb.Slug, lastStatus, waitCtx.Err())
		case <-timer.C:
		}

		cur, err := r.data.Client.GetSandbox(waitCtx, sb.Slug)
		if err != nil {
			return nil, err
		}
		lastStatus = cur.Status
		if done, err := check(cur); done || err != nil {
			return cur, err
		}

		delay *= 2
		if delay > maxSandboxPollInterval {
			delay = maxSandboxPollInterval
		}
		timer.Reset(delay)
	}
}

func formatSandboxFailure(sb *client.Sandbox) error {
	switch {
	case sb.FailureReason != "" && sb.FailureMessage != "":
		return fmt.Errorf("sandbox %q failed to start (%s): %s", sb.Slug, sb.FailureReason, sb.FailureMessage)
	case sb.FailureReason != "":
		return fmt.Errorf("sandbox %q failed to start (%s)", sb.Slug, sb.FailureReason)
	case sb.FailureMessage != "":
		return fmt.Errorf("sandbox %q failed to start: %s", sb.Slug, sb.FailureMessage)
	default:
		return fmt.Errorf("sandbox %q failed to start", sb.Slug)
	}
}

func (r *sandboxResource) applySecretDiff(ctx context.Context, slug string, current, desired []string) error {
	var toUnbind, toBind []string
	for _, id := range current {
		if !slices.Contains(desired, id) {
			toUnbind = append(toUnbind, id)
		}
	}
	for _, id := range desired {
		if !slices.Contains(current, id) {
			toBind = append(toBind, id)
		}
	}
	sort.Strings(toUnbind)
	sort.Strings(toBind)

	for _, id := range toUnbind {
		if err := r.data.Client.UnbindSecret(ctx, slug, id); err != nil && !isNotFound(err) {
			return err
		}
	}
	for _, id := range toBind {
		if _, err := r.data.Client.BindSecret(ctx, slug, id); err != nil {
			return err
		}
	}
	return nil
}

type portSpec struct {
	port      int
	isPrimary bool
}

// applyPortDiff reconciles exposed ports. Because the islet-run API returns 409 when
// POST /ports is called with is_primary=false on an already-exposed port, demotions
// from primary to non-primary are unexposed first and then re-exposed, and any new
// primary port is exposed last so it atomically clears any prior primary flag.
func (r *sandboxResource) applyPortDiff(ctx context.Context, slug string, current, desired []portSpec) error {
	curByPort := make(map[int]portSpec, len(current))
	for _, p := range current {
		curByPort[p.port] = p
	}
	desByPort := make(map[int]portSpec, len(desired))
	for _, p := range desired {
		desByPort[p.port] = p
	}

	var toUnexpose []int
	var toExposeNonPrimary []int
	var toExposePrimary []int

	for port, cur := range curByPort {
		des, keep := desByPort[port]
		if !keep {
			toUnexpose = append(toUnexpose, port)
			continue
		}
		if cur.isPrimary && !des.isPrimary {
			toUnexpose = append(toUnexpose, port)
			toExposeNonPrimary = append(toExposeNonPrimary, port)
		}
	}
	for port, des := range desByPort {
		cur, exists := curByPort[port]
		if !exists {
			if des.isPrimary {
				toExposePrimary = append(toExposePrimary, port)
			} else {
				toExposeNonPrimary = append(toExposeNonPrimary, port)
			}
			continue
		}
		if !cur.isPrimary && des.isPrimary {
			toExposePrimary = append(toExposePrimary, port)
		}
	}

	sort.Ints(toUnexpose)
	sort.Ints(toExposeNonPrimary)
	sort.Ints(toExposePrimary)

	for _, port := range toUnexpose {
		if err := r.data.Client.UnexposePort(ctx, slug, port); err != nil && !isNotFound(err) {
			return err
		}
	}
	for _, port := range toExposeNonPrimary {
		if _, err := r.data.Client.ExposePort(ctx, slug, port, false); err != nil {
			return err
		}
	}
	for _, port := range toExposePrimary {
		if _, err := r.data.Client.ExposePort(ctx, slug, port, true); err != nil {
			return err
		}
	}
	return nil
}

func createSandboxRequestFromModel(ctx context.Context, m sandboxResourceModel) (client.CreateSandboxRequest, diag.Diagnostics) {
	var diags diag.Diagnostics
	req := client.CreateSandboxRequest{
		Slug:                 m.Slug.ValueString(),
		VPC:                  m.VPC.ValueString(),
		OCIImage:             m.OCIImage.ValueString(),
		Workdir:              m.Workdir.ValueString(),
		Mode:                 m.Mode.ValueString(),
		AlwaysOn:             m.AlwaysOn.ValueBool(),
		VCPU:                 int(m.VCPU.ValueInt64()),
		RAMMB:                int(m.RAMMB.ValueInt64()),
		DiskMB:               int(m.DiskMB.ValueInt64()),
		NestedContainers:     m.NestedContainers.ValueBool(),
		RegistryCredentialID: m.RegistryCredentialID.ValueString(),
	}
	if !m.TTLSeconds.IsNull() && !m.TTLSeconds.IsUnknown() {
		req.TTLSeconds = int(m.TTLSeconds.ValueInt64())
	}
	if !m.WarmIdleTimeoutSec.IsNull() && !m.WarmIdleTimeoutSec.IsUnknown() {
		req.WarmIdleTimeoutSec = int(m.WarmIdleTimeoutSec.ValueInt64())
	}
	if !m.BandwidthUpMbps.IsNull() && !m.BandwidthUpMbps.IsUnknown() {
		req.BandwidthUpMbps = int(m.BandwidthUpMbps.ValueInt64())
	}
	if !m.BandwidthDownMbps.IsNull() && !m.BandwidthDownMbps.IsUnknown() {
		req.BandwidthDownMbps = int(m.BandwidthDownMbps.ValueInt64())
	}
	if !m.ContainerScratchMB.IsNull() && !m.ContainerScratchMB.IsUnknown() {
		req.ContainerScratchMB = int(m.ContainerScratchMB.ValueInt64())
	}
	if !m.Cmd.IsNull() && !m.Cmd.IsUnknown() {
		diags.Append(m.Cmd.ElementsAs(ctx, &req.Cmd, false)...)
	}
	if !m.Entrypoint.IsNull() && !m.Entrypoint.IsUnknown() {
		diags.Append(m.Entrypoint.ElementsAs(ctx, &req.Entrypoint, false)...)
	}
	if !m.Env.IsNull() && !m.Env.IsUnknown() {
		diags.Append(m.Env.ElementsAs(ctx, &req.Env, false)...)
	}
	if !m.Tags.IsNull() && !m.Tags.IsUnknown() {
		diags.Append(m.Tags.ElementsAs(ctx, &req.Tags, false)...)
	}
	if !m.SecretIDs.IsNull() && !m.SecretIDs.IsUnknown() {
		diags.Append(m.SecretIDs.ElementsAs(ctx, &req.SecretIDs, false)...)
	}
	if !m.Workspaces.IsNull() && !m.Workspaces.IsUnknown() {
		var wsModels []sandboxWorkspaceModel
		diags.Append(m.Workspaces.ElementsAs(ctx, &wsModels, false)...)
		if !diags.HasError() {
			req.Workspaces = make([]client.WorkspaceMountRequest, len(wsModels))
			for i, w := range wsModels {
				req.Workspaces[i] = client.WorkspaceMountRequest{
					WorkspaceID: w.WorkspaceID.ValueString(),
					MountPath:   w.MountPath.ValueString(),
					AccessMode:  w.AccessMode.ValueString(),
				}
			}
		}
	}
	return req, diags
}

func portSpecsFromSet(ctx context.Context, set types.Set) ([]portSpec, diag.Diagnostics) {
	if set.IsNull() || set.IsUnknown() {
		return nil, nil
	}
	var models []sandboxPortModel
	diags := set.ElementsAs(ctx, &models, false)
	if diags.HasError() {
		return nil, diags
	}
	specs := make([]portSpec, len(models))
	for i, m := range models {
		specs[i] = portSpec{
			port:      int(m.Port.ValueInt64()),
			isPrimary: m.IsPrimary.ValueBool(),
		}
	}
	return specs, diags
}

func sandboxModelFromAPI(ctx context.Context, sb client.Sandbox, prev *sandboxResourceModel) (sandboxResourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics

	vpcRef := sb.VPCName
	if vpcRef == "" {
		vpcRef = sb.VPCID
	}
	waitForRunning := types.BoolValue(true)
	createTimeout := types.StringValue(defaultSandboxCreateTimeout)
	regCredID := types.StringNull()
	ttlSeconds := types.Int64Null()
	var prevCmd, prevEntrypoint, prevWorkspaces types.List
	var prevEnv types.Map
	var prevTags, prevSecretIDs, prevPorts types.Set

	if prev != nil {
		if !prev.VPC.IsNull() && !prev.VPC.IsUnknown() {
			p := prev.VPC.ValueString()
			if p == sb.VPCName || p == sb.VPCID {
				vpcRef = p
			}
		}
		if !prev.WaitForRunning.IsNull() && !prev.WaitForRunning.IsUnknown() {
			waitForRunning = prev.WaitForRunning
		}
		if !prev.CreateTimeout.IsNull() && !prev.CreateTimeout.IsUnknown() {
			createTimeout = prev.CreateTimeout
		}
		if !prev.RegistryCredentialID.IsNull() && !prev.RegistryCredentialID.IsUnknown() {
			regCredID = prev.RegistryCredentialID
		}
		if !prev.TTLSeconds.IsNull() && !prev.TTLSeconds.IsUnknown() {
			ttlSeconds = prev.TTLSeconds
		}
		prevCmd = prev.Cmd
		prevEntrypoint = prev.Entrypoint
		prevEnv = prev.Env
		prevWorkspaces = prev.Workspaces
		prevTags = prev.Tags
		prevSecretIDs = prev.SecretIDs
		prevPorts = prev.Ports
	}

	cmd, d := stringSliceToList(ctx, sb.Cmd, prevCmd)
	diags.Append(d...)
	entrypoint, d := stringSliceToList(ctx, sb.Entrypoint, prevEntrypoint)
	diags.Append(d...)
	env, d := stringMapToTFMap(ctx, sb.Env, prevEnv)
	diags.Append(d...)
	tags, d := stringSliceToSet(ctx, sb.Tags, prevTags)
	diags.Append(d...)
	secretIDs, d := stringSliceToSet(ctx, sb.SecretIDs, prevSecretIDs)
	diags.Append(d...)
	workspaces, d := workspaceAttachmentsToList(ctx, sb.Workspaces, prevWorkspaces)
	diags.Append(d...)
	ports, exposures, d := portExposuresToTF(ctx, sb.PortExposures, prevPorts)
	diags.Append(d...)

	return sandboxResourceModel{
		ID:                   types.StringValue(sb.ID),
		Slug:                 types.StringValue(sb.Slug),
		VPC:                  types.StringValue(vpcRef),
		VPCID:                types.StringValue(sb.VPCID),
		VPCName:              stringOrNull(sb.VPCName),
		OCIImage:             types.StringValue(sb.OCIImage),
		OCIDigest:            stringOrNull(sb.OCIDigest),
		RegistryCredentialID: regCredID,
		Cmd:                  cmd,
		Entrypoint:           entrypoint,
		Workdir:              stringOrNull(sb.Workdir),
		Env:                  env,
		Mode:                 types.StringValue(sb.Mode),
		AlwaysOn:             types.BoolValue(sb.AlwaysOn),
		TTLSeconds:           ttlSeconds,
		WarmIdleTimeoutSec:   types.Int64Value(int64(sb.WarmIdleTimeoutSec)),
		VCPU:                 types.Int64Value(int64(sb.VCPU)),
		RAMMB:                types.Int64Value(int64(sb.RAMMB)),
		DiskMB:               types.Int64Value(int64(sb.DiskMB)),
		BandwidthUpMbps:      types.Int64Value(int64(sb.BandwidthUpMbps)),
		BandwidthDownMbps:    types.Int64Value(int64(sb.BandwidthDownMbps)),
		NestedContainers:     types.BoolValue(sb.NestedContainers),
		ContainerScratchMB:   types.Int64Value(int64(sb.ContainerScratchMB)),
		Workspaces:           workspaces,
		Tags:                 tags,
		SecretIDs:            secretIDs,
		Ports:                ports,
		PortExposures:        exposures,
		WaitForRunning:       waitForRunning,
		CreateTimeout:        createTimeout,
		Status:               types.StringValue(sb.Status),
		InternalIP:           stringOrNull(sb.InternalIP),
		InternalIPv6:         stringOrNull(sb.InternalIPv6),
		CreatedAt:            formatTime(sb.CreatedAt),
		UpdatedAt:            formatTime(sb.UpdatedAt),
	}, diags
}

func stringSliceToList(ctx context.Context, values []string, prev types.List) (types.List, diag.Diagnostics) {
	if len(values) == 0 {
		if !prev.IsNull() && !prev.IsUnknown() && len(prev.Elements()) == 0 {
			return types.ListValueFrom(ctx, types.StringType, []string{})
		}
		return types.ListNull(types.StringType), nil
	}
	return types.ListValueFrom(ctx, types.StringType, values)
}

func stringMapToTFMap(ctx context.Context, values map[string]string, prev types.Map) (types.Map, diag.Diagnostics) {
	if len(values) == 0 {
		if !prev.IsNull() && !prev.IsUnknown() && len(prev.Elements()) == 0 {
			return types.MapValueFrom(ctx, types.StringType, map[string]string{})
		}
		return types.MapNull(types.StringType), nil
	}
	return types.MapValueFrom(ctx, types.StringType, values)
}

func workspaceAttachmentsToList(ctx context.Context, items []client.WorkspaceAttachment, prev types.List) (types.List, diag.Diagnostics) {
	if len(items) == 0 {
		if !prev.IsNull() && !prev.IsUnknown() && len(prev.Elements()) == 0 {
			return types.ListValueFrom(ctx, sandboxWorkspaceObjectType, []sandboxWorkspaceModel{})
		}
		return types.ListNull(sandboxWorkspaceObjectType), nil
	}
	models := make([]sandboxWorkspaceModel, len(items))
	for i, w := range items {
		models[i] = sandboxWorkspaceModel{
			WorkspaceID: types.StringValue(w.WorkspaceID),
			MountPath:   types.StringValue(w.MountPath),
			AccessMode:  types.StringValue(w.AccessMode),
		}
	}
	return types.ListValueFrom(ctx, sandboxWorkspaceObjectType, models)
}

func portExposuresToTF(ctx context.Context, items []client.PortExposure, prevPorts types.Set) (types.Set, types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	sorted := slices.Clone(items)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Port < sorted[j].Port })

	expModels := make([]sandboxPortExposureModel, len(sorted))
	portModels := make([]sandboxPortModel, len(sorted))
	for i, p := range sorted {
		expModels[i] = sandboxPortExposureModel{
			ID:        types.StringValue(p.ID),
			Port:      types.Int64Value(int64(p.Port)),
			IsPrimary: types.BoolValue(p.IsPrimary),
			URL:       stringOrNull(p.URL),
		}
		portModels[i] = sandboxPortModel{
			Port:      types.Int64Value(int64(p.Port)),
			IsPrimary: types.BoolValue(p.IsPrimary),
		}
	}

	exposures, d := types.ListValueFrom(ctx, sandboxPortExposureObjectType, expModels)
	diags.Append(d...)

	var ports types.Set
	if len(portModels) == 0 {
		if !prevPorts.IsNull() && !prevPorts.IsUnknown() && len(prevPorts.Elements()) == 0 {
			ports, d = types.SetValueFrom(ctx, sandboxPortObjectType, []sandboxPortModel{})
			diags.Append(d...)
		} else {
			ports = types.SetNull(sandboxPortObjectType)
		}
	} else {
		ports, d = types.SetValueFrom(ctx, sandboxPortObjectType, portModels)
		diags.Append(d...)
	}
	return ports, exposures, diags
}

type sandboxPortsValidator struct{}

func (v sandboxPortsValidator) Description(_ context.Context) string {
	return "port numbers must be unique and at most one port may set is_primary = true"
}

func (v sandboxPortsValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v sandboxPortsValidator) ValidateSet(ctx context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var models []sandboxPortModel
	diags := req.ConfigValue.ElementsAs(ctx, &models, false)
	resp.Diagnostics.Append(diags...)
	if diags.HasError() {
		return
	}

	seen := make(map[int64]struct{}, len(models))
	primaryCount := 0
	for _, m := range models {
		if !m.Port.IsNull() && !m.Port.IsUnknown() {
			p := m.Port.ValueInt64()
			if _, dup := seen[p]; dup {
				resp.Diagnostics.AddAttributeError(
					req.Path,
					"Duplicate port exposure",
					fmt.Sprintf("Duplicate port %d in `ports`; each port may only be listed once.", p),
				)
			}
			seen[p] = struct{}{}
		}
		if !m.IsNullOrUnknownPrimary() && m.IsPrimary.ValueBool() {
			primaryCount++
		}
	}
	if primaryCount > 1 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Multiple primary ports configured",
			"At most one entry in `ports` may set `is_primary = true`.",
		)
	}
}

func (m sandboxPortModel) IsNullOrUnknownPrimary() bool {
	return m.IsPrimary.IsNull() || m.IsPrimary.IsUnknown()
}

type positiveDurationValidator struct{}

func (v positiveDurationValidator) Description(_ context.Context) string {
	return "value must be a positive Go duration string (e.g. 30s, 5m)"
}

func (v positiveDurationValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v positiveDurationValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	raw := req.ConfigValue.ValueString()
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid duration",
			fmt.Sprintf("Expected a positive Go duration string (for example `30s` or `5m`), got %q.", raw),
		)
	}
}

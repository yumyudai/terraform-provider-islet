package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

var (
	_ resource.Resource                   = &secretResource{}
	_ resource.ResourceWithConfigure      = &secretResource{}
	_ resource.ResourceWithValidateConfig = &secretResource{}
	_ resource.ResourceWithImportState    = &secretResource{}
)

type secretResource struct {
	data *ProviderData
}

type secretResourceModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Value          types.String `tfsdk:"value"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
	SecretVersion  types.Int64  `tfsdk:"secret_version"`
	CreatedAt      types.String `tfsdk:"created_at"`
	UpdatedAt      types.String `tfsdk:"updated_at"`
}

// NewSecretResource returns a new islet_secret resource instance.
func NewSecretResource() resource.Resource {
	return &secretResource{}
}

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a write-only secret in islet.sh that can be bound to sandboxes as an environment variable (takes effect on cold start). Supports both sensitive state-backed `value` and OpenTofu 1.11+ write-only `value_wo` + `value_wo_version` to keep plaintext out of state files. Import using `<secret_id>` (imports metadata only; set `value` or `value_wo` + `value_wo_version` for subsequent rotations).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID) of the secret.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Environment variable name of the secret. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"value": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Secret plaintext value stored in Terraform/OpenTofu state and rotated in place via `PATCH /v1/secrets/{id}` when changed. Mutually exclusive with `value_wo` and cannot be combined with `value_wo_version`. Because the API is write-only, `Read` preserves the prior value from state.",
			},
			"value_wo": schema.StringAttribute{
				Optional:            true,
				WriteOnly:           true,
				Sensitive:           true,
				MarkdownDescription: "Write-only secret plaintext value (OpenTofu 1.11+). Never persisted in plan or state files. Must be paired with `value_wo_version` and is mutually exclusive with `value`.",
			},
			"value_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Version trigger paired with `value_wo`. Increment or change this value to rotate the secret in place via `PATCH /v1/secrets/{id}` without storing plaintext in state. Required when `value_wo` is set and forbidden when `value` is set.",
			},
			"secret_version": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Monotonically increasing server-assigned version incremented on each rotation.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the secret was created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC3339 timestamp when the secret was last updated.",
			},
		},
	}
}

func (r *secretResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *secretResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config secretResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	hasValue := !config.Value.IsNull()
	hasValueWO := !config.ValueWO.IsNull()
	hasWOVersion := !config.ValueWOVersion.IsNull()

	if hasValue && hasValueWO {
		resp.Diagnostics.AddAttributeError(
			path.Root("value_wo"),
			"Conflicting secret value attributes",
			"`value` and `value_wo` are mutually exclusive and cannot both be set.",
		)
		return
	}
	if !hasValue && !hasValueWO {
		resp.Diagnostics.AddError(
			"Missing secret value",
			"Either `value` or `value_wo` (with `value_wo_version`) must be set.",
		)
		return
	}
	if hasValueWO && !hasWOVersion {
		resp.Diagnostics.AddAttributeError(
			path.Root("value_wo_version"),
			"Missing write-only secret version",
			"`value_wo_version` is required when `value_wo` is set.",
		)
	}
	if hasValue && hasWOVersion {
		resp.Diagnostics.AddAttributeError(
			path.Root("value_wo_version"),
			"Unexpected write-only secret version",
			"`value_wo_version` cannot be set when `value` is used; pair it only with `value_wo`.",
		)
	}
	if hasValue && !config.Value.IsUnknown() && config.Value.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("value"),
			"Empty secret value",
			"`value` must not be empty.",
		)
	}
	if hasValueWO && !config.ValueWO.IsUnknown() && config.ValueWO.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("value_wo"),
			"Empty write-only secret value",
			"`value_wo` must not be empty.",
		)
	}
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config secretResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	useWO := !config.ValueWO.IsNull()
	var secretVal string
	if useWO {
		if config.ValueWO.IsUnknown() {
			resp.Diagnostics.AddAttributeError(
				path.Root("value_wo"),
				"Unknown write-only secret value",
				"`value_wo` must be known when creating the secret.",
			)
			return
		}
		secretVal = config.ValueWO.ValueString()
	} else {
		secretVal = plan.Value.ValueString()
	}

	sec, err := r.data.Client.CreateSecret(ctx, plan.Name.ValueString(), secretVal)
	if err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error creating islet secret", err, r.data.APIKey, secretVal)
		return
	}

	state := secretModelFromAPI(*sec, plan.Value, plan.ValueWOVersion, useWO)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state secretResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	sec, err := r.data.Client.GetSecret(ctx, state.ID.ValueString())
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error reading islet secret", err, r.data.APIKey)
		return
	}

	useWO := !state.ValueWOVersion.IsNull()
	updated := secretModelFromAPI(*sec, state.Value, state.ValueWOVersion, useWO)
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, config secretResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	useWO := !config.ValueWO.IsNull()
	var sec *client.Secret
	var err error

	if useWO {
		shouldRotate := !plan.ValueWOVersion.Equal(state.ValueWOVersion)
		if shouldRotate {
			if config.ValueWO.IsUnknown() {
				resp.Diagnostics.AddAttributeError(
					path.Root("value_wo"),
					"Unknown write-only secret value",
					"`value_wo` must be known when rotating the secret.",
				)
				return
			}
			secretVal := config.ValueWO.ValueString()
			sec, err = r.data.Client.UpdateSecret(ctx, state.ID.ValueString(), secretVal)
			if err != nil {
				scrubDiagnosticError(&resp.Diagnostics, "Error rotating islet secret", err, r.data.APIKey, secretVal)
				return
			}
		} else {
			sec, err = r.data.Client.GetSecret(ctx, state.ID.ValueString())
			if err != nil {
				scrubDiagnosticError(&resp.Diagnostics, "Error reading islet secret", err, r.data.APIKey)
				return
			}
		}
	} else {
		shouldRotate := !plan.Value.Equal(state.Value)
		if shouldRotate {
			secretVal := plan.Value.ValueString()
			sec, err = r.data.Client.UpdateSecret(ctx, state.ID.ValueString(), secretVal)
			if err != nil {
				scrubDiagnosticError(&resp.Diagnostics, "Error updating islet secret", err, r.data.APIKey, secretVal)
				return
			}
		} else {
			sec, err = r.data.Client.GetSecret(ctx, state.ID.ValueString())
			if err != nil {
				scrubDiagnosticError(&resp.Diagnostics, "Error reading islet secret", err, r.data.APIKey)
				return
			}
		}
	}

	updated := secretModelFromAPI(*sec, plan.Value, plan.ValueWOVersion, useWO)
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state secretResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.data.Client.DeleteSecret(ctx, state.ID.ValueString()); err != nil && !isNotFound(err) {
		scrubDiagnosticError(&resp.Diagnostics, "Error deleting islet secret", err, r.data.APIKey)
	}
}

func (r *secretResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func secretModelFromAPI(sec client.Secret, value types.String, valueWOVersion types.Int64, useWO bool) secretResourceModel {
	m := secretResourceModel{
		ID:            types.StringValue(sec.ID),
		Name:          types.StringValue(sec.Name),
		ValueWO:       types.StringNull(),
		SecretVersion: types.Int64Value(int64(sec.SecretVersion)),
		CreatedAt:     formatTime(sec.CreatedAt),
		UpdatedAt:     formatTime(sec.UpdatedAt),
	}
	if useWO {
		m.Value = types.StringNull()
		m.ValueWOVersion = valueWOVersion
	} else {
		m.Value = value
		m.ValueWOVersion = types.Int64Null()
	}
	return m
}

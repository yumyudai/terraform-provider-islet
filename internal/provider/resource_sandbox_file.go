package provider

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

const defaultSandboxFileMode = "0644"

var (
	_ resource.Resource                   = &sandboxFileResource{}
	_ resource.ResourceWithConfigure      = &sandboxFileResource{}
	_ resource.ResourceWithValidateConfig = &sandboxFileResource{}
	_ resource.ResourceWithModifyPlan     = &sandboxFileResource{}
)

type sandboxFileResource struct {
	data *ProviderData
}

type sandboxFileResourceModel struct {
	ID              types.String `tfsdk:"id"`
	Sandbox         types.String `tfsdk:"sandbox"`
	Path            types.String `tfsdk:"path"`
	Content         types.String `tfsdk:"content"`
	ContentBase64   types.String `tfsdk:"content_base64"`
	SourceFile      types.String `tfsdk:"source_file"`
	Mode            types.String `tfsdk:"mode"`
	WakeIfSuspended types.Bool   `tfsdk:"wake_if_suspended"`
	ContentSHA256   types.String `tfsdk:"content_sha256"`
}

// NewSandboxFileResource returns a new islet_sandbox_file resource instance.
func NewSandboxFileResource() resource.Resource {
	return &sandboxFileResource{}
}

func (r *sandboxFileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sandbox_file"
}

func (r *sandboxFileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Copies a single file into an `islet_sandbox` via `POST /v1/sandboxes/{slug}/cp?path=<dir>` using a single POSIX USTAR tar entry. Content and `mode` changes update the file in place (including edits to a local `source_file`). `Read` checks sandbox existence (`404` removes the resource from state) without waking suspended sandboxes. `Delete` is a state-only no-op.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Synthetic resource identifier formatted as `<sandbox>:<clean_path>`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sandbox": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Slug of the target sandbox. Changing this forces a new resource to be created.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"path": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Absolute destination file path inside the sandbox (must start with `/`, must not be `/`, end with `/`, contain NUL bytes, or contain `.` or `..` segments). Changing this forces a new resource to be created.",
				Validators: []validator.String{
					sandboxFilePathValidator{},
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"content": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Inline UTF-8 file content. Exactly one of `content`, `content_base64`, or `source_file` must be specified.",
			},
			"content_base64": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Base64-encoded file content (standard encoding). Exactly one of `content`, `content_base64`, or `source_file` must be specified.",
				Validators: []validator.String{
					base64Validator{},
				},
			},
			"source_file": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Path to a local file to copy. Changes to the file contents on disk update `content_sha256` during plan and trigger an in-place re-upload. Exactly one of `content`, `content_base64`, or `source_file` must be specified.",
			},
			"mode": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultSandboxFileMode),
				MarkdownDescription: "Octal POSIX file permissions (3 or 4 octal digits, `0000` to `07777`). Defaults to `\"0644\"`.",
				Validators: []validator.String{
					octalModeValidator{},
				},
			},
			"wake_if_suspended": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Automatically call `POST /v1/sandboxes/{slug}/wake` and wait for `running` status if upload returns HTTP `409 invalid_state`. Defaults to `true`.",
			},
			"content_sha256": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Lowercase hex SHA-256 digest of the file bytes.",
			},
		},
	}
}

func (r *sandboxFileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *sandboxFileResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config sandboxFileResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateFileContentSources(config.Content, config.ContentBase64, config.SourceFile, &resp.Diagnostics)
}

func (r *sandboxFileResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan sandboxFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	applyContentSHA256Plan(ctx, plan.Content, plan.ContentBase64, plan.SourceFile, &resp.Plan, &resp.Diagnostics)
}

func (r *sandboxFileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sandboxFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	data, shaHex, _, attrPath, err := readAndHashFileContent(plan.Content, plan.ContentBase64, plan.SourceFile)
	if err != nil {
		resp.Diagnostics.AddAttributeError(attrPath, "Invalid file content source", err.Error())
		return
	}
	modeVal, err := parseOctalMode(plan.Mode.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid file mode", err.Error())
		return
	}

	slug := plan.Sandbox.ValueString()
	cleanPath := path.Clean(plan.Path.ValueString())
	if err := copyFileWithAutoWake(ctx, r.data.Client, slug, cleanPath, data, modeVal, plan.WakeIfSuspended.ValueBool()); err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error copying file to islet sandbox", err, r.data.APIKey)
		return
	}

	plan.ID = types.StringValue(slug + ":" + cleanPath)
	plan.ContentSHA256 = types.StringValue(shaHex)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sandboxFileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state sandboxFileResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if _, err := r.data.Client.GetSandbox(ctx, state.Sandbox.ValueString()); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error checking islet sandbox for islet_sandbox_file", err, r.data.APIKey)
	}
}

func (r *sandboxFileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sandboxFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	plan.ID = state.ID

	if !plan.ContentSHA256.Equal(state.ContentSHA256) || !plan.Mode.Equal(state.Mode) {
		data, shaHex, _, attrPath, err := readAndHashFileContent(plan.Content, plan.ContentBase64, plan.SourceFile)
		if err != nil {
			resp.Diagnostics.AddAttributeError(attrPath, "Invalid file content source", err.Error())
			return
		}
		modeVal, err := parseOctalMode(plan.Mode.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid file mode", err.Error())
			return
		}

		slug := plan.Sandbox.ValueString()
		cleanPath := path.Clean(plan.Path.ValueString())
		if err := copyFileWithAutoWake(ctx, r.data.Client, slug, cleanPath, data, modeVal, plan.WakeIfSuspended.ValueBool()); err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error updating file in islet sandbox", err, r.data.APIKey)
			return
		}
		plan.ContentSHA256 = types.StringValue(shaHex)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sandboxFileResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	// Removing islet_sandbox_file removes it from Terraform state only.
}

func copyFileWithAutoWake(ctx context.Context, c *client.Client, slug, absPath string, data []byte, mode int64, wakeIfSuspended bool) error {
	err := c.CopyFileToSandbox(ctx, slug, absPath, data, mode)
	if err != nil && isInvalidState(err) && wakeIfSuspended {
		if wakeErr := wakeAndWaitForRunning(ctx, c, slug, defaultWakeTimeout); wakeErr != nil {
			return wakeErr
		}
		return c.CopyFileToSandbox(ctx, slug, absPath, data, mode)
	}
	return err
}

func validateSandboxFilePath(raw string) error {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return fmt.Errorf("sandbox file path must not be empty or contain NUL bytes")
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("sandbox file path %q must be absolute (start with '/')", raw)
	}
	if raw == "/" {
		return fmt.Errorf("sandbox file path must not be '/'")
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("sandbox file path %q must not end with '/'", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("sandbox file path %q must not contain '.' or '..' segments", raw)
		}
	}
	if clean := path.Clean(raw); clean == "/" || clean == "." {
		return fmt.Errorf("sandbox file path %q must point to a file", raw)
	}
	return nil
}

func parseOctalMode(raw string) (int64, error) {
	if len(raw) < 3 || len(raw) > 4 {
		return 0, fmt.Errorf("file mode %q must be 3 or 4 octal digits (0000 to 07777)", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '7' {
			return 0, fmt.Errorf("file mode %q must contain only octal digits (0-7)", raw)
		}
	}
	val, err := strconv.ParseInt(raw, 8, 64)
	if err != nil || val < 0 || val > 0o7777 {
		return 0, fmt.Errorf("file mode %q must be between 0000 and 07777", raw)
	}
	return val, nil
}

type sandboxFilePathValidator struct{}

func (v sandboxFilePathValidator) Description(_ context.Context) string {
	return "value must be an absolute file path without NUL bytes, trailing '/', or '.'/'..' segments"
}

func (v sandboxFilePathValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v sandboxFilePathValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := validateSandboxFilePath(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid sandbox file path", err.Error())
	}
}

type octalModeValidator struct{}

func (v octalModeValidator) Description(_ context.Context) string {
	return "value must be a 3- or 4-digit octal permission mode between 0000 and 07777"
}

func (v octalModeValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v octalModeValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := parseOctalMode(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid file mode", err.Error())
	}
}

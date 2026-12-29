package provider

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	pPath "github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = &workspaceFileResource{}
	_ resource.ResourceWithConfigure      = &workspaceFileResource{}
	_ resource.ResourceWithValidateConfig = &workspaceFileResource{}
	_ resource.ResourceWithModifyPlan     = &workspaceFileResource{}
)

type workspaceFileResource struct {
	data *ProviderData
}

type workspaceFileResourceModel struct {
	ID            types.String `tfsdk:"id"`
	WorkspaceID   types.String `tfsdk:"workspace_id"`
	Path          types.String `tfsdk:"path"`
	Content       types.String `tfsdk:"content"`
	ContentBase64 types.String `tfsdk:"content_base64"`
	SourceFile    types.String `tfsdk:"source_file"`
	ContentSHA256 types.String `tfsdk:"content_sha256"`
}

// NewWorkspaceFileResource returns a new islet_workspace_file resource instance.
func NewWorkspaceFileResource() resource.Resource {
	return &workspaceFileResource{}
}

func (r *workspaceFileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workspace_file"
}

func (r *workspaceFileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Uploads a file into an `islet_workspace` via `PUT /v1/workspaces/{id}/files/upload`. Content changes update the file in place based on `content_sha256` (including edits to a local `source_file`). `Read` checks existence in the parent directory listing via `GET /v1/workspaces/{id}/files` without downloading file contents. `Delete` removes the resource from Terraform state only because the islet.sh API does not expose a single-file delete endpoint on workspaces.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Synthetic resource identifier formatted as `<workspace_id>:<normalized_path>`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"workspace_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "UUID of the target workspace. Changing this forces a new resource to be created.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"path": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Relative destination file path inside the workspace (must not be empty, `/`, end with `/`, contain NUL bytes, or contain `..` segments). Changing this forces a new resource to be created.",
				Validators: []validator.String{
					workspaceFilePathValidator{},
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
				MarkdownDescription: "Path to a local file to upload. Changes to the file contents on disk update `content_sha256` during plan and trigger an in-place re-upload. Exactly one of `content`, `content_base64`, or `source_file` must be specified.",
			},
			"content_sha256": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Lowercase hex SHA-256 digest of the file bytes.",
			},
		},
	}
}

func (r *workspaceFileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *workspaceFileResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config workspaceFileResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateFileContentSources(config.Content, config.ContentBase64, config.SourceFile, &resp.Diagnostics)
}

func (r *workspaceFileResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan workspaceFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	applyContentSHA256Plan(ctx, plan.Content, plan.ContentBase64, plan.SourceFile, &resp.Plan, &resp.Diagnostics)
}

func (r *workspaceFileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan workspaceFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	data, shaHex, _, attrPath, err := readAndHashFileContent(plan.Content, plan.ContentBase64, plan.SourceFile)
	if err != nil {
		resp.Diagnostics.AddAttributeError(attrPath, "Invalid file content source", err.Error())
		return
	}

	wsID := plan.WorkspaceID.ValueString()
	normPath := normalizeWorkspaceFilePath(plan.Path.ValueString())
	if err := r.data.Client.UploadWorkspaceFile(ctx, wsID, normPath, data); err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error uploading workspace file", err, r.data.APIKey)
		return
	}

	plan.ID = types.StringValue(wsID + ":" + normPath)
	plan.ContentSHA256 = types.StringValue(shaHex)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *workspaceFileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state workspaceFileResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	wsID := state.WorkspaceID.ValueString()
	normPath := normalizeWorkspaceFilePath(state.Path.ValueString())
	parentDir := path.Dir(normPath)
	if parentDir == "." {
		parentDir = ""
	}
	baseName := path.Base(normPath)

	entries, err := r.data.Client.ListWorkspaceFiles(ctx, wsID, parentDir)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error listing workspace files", err, r.data.APIKey)
		return
	}

	found := false
	for _, entry := range entries {
		if entry.Type == "dir" {
			continue
		}
		if entry.Path != "" {
			if normalizeWorkspaceFilePath(entry.Path) == normPath {
				found = true
				break
			}
			continue
		}
		if entry.Name == baseName {
			found = true
			break
		}
	}
	if !found {
		resp.State.RemoveResource(ctx)
	}
}

func (r *workspaceFileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state workspaceFileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	data, shaHex, _, attrPath, err := readAndHashFileContent(plan.Content, plan.ContentBase64, plan.SourceFile)
	if err != nil {
		resp.Diagnostics.AddAttributeError(attrPath, "Invalid file content source", err.Error())
		return
	}

	wsID := plan.WorkspaceID.ValueString()
	normPath := normalizeWorkspaceFilePath(plan.Path.ValueString())
	if err := r.data.Client.UploadWorkspaceFile(ctx, wsID, normPath, data); err != nil {
		scrubDiagnosticError(&resp.Diagnostics, "Error updating workspace file", err, r.data.APIKey)
		return
	}

	plan.ID = state.ID
	plan.ContentSHA256 = types.StringValue(shaHex)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *workspaceFileResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	// The islet.sh API does not provide a single-file delete endpoint on workspaces;
	// deleting this resource removes it from Terraform state only.
}

func validateWorkspaceFilePath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(raw, 0) {
		return fmt.Errorf("workspace file path must not be empty or contain NUL bytes")
	}
	if strings.HasSuffix(trimmed, "/") {
		return fmt.Errorf("workspace file path %q must not end with '/'", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return fmt.Errorf("workspace file path %q must not contain '..' traversal segments", raw)
		}
	}
	if normalizeWorkspaceFilePath(raw) == "" {
		return fmt.Errorf("workspace file path %q must point to a file, not the root directory", raw)
	}
	return nil
}

func normalizeWorkspaceFilePath(raw string) string {
	clean := path.Clean("/" + strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "." {
		return ""
	}
	return clean
}

type workspaceFilePathValidator struct{}

func (v workspaceFilePathValidator) Description(_ context.Context) string {
	return "value must be a non-empty file path without NUL bytes, '..' segments, trailing '/', or root '/'"
}

func (v workspaceFilePathValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v workspaceFilePathValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := validateWorkspaceFilePath(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid workspace file path", err.Error())
	}
}

type base64Validator struct{}

func (v base64Validator) Description(_ context.Context) string {
	return "value must be valid standard base64"
}

func (v base64Validator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v base64Validator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := base64.StdEncoding.DecodeString(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid base64 content", err.Error())
	}
}

func validateFileContentSources(content, contentB64, sourceFile types.String, diags *diag.Diagnostics) {
	count := 0
	if !content.IsNull() {
		count++
	}
	if !contentB64.IsNull() {
		count++
	}
	if !sourceFile.IsNull() {
		count++
	}
	switch {
	case count == 0:
		diags.AddError(
			"Missing file content source",
			"Exactly one of `content`, `content_base64`, or `source_file` must be specified.",
		)
	case count > 1:
		diags.AddError(
			"Conflicting file content sources",
			"Only one of `content`, `content_base64`, or `source_file` may be specified.",
		)
	}
}

func readAndHashFileContent(content, contentB64, sourceFile types.String) (data []byte, shaHex string, unknown bool, attrPath pPath.Path, err error) {
	switch {
	case !content.IsNull():
		if content.IsUnknown() {
			return nil, "", true, pPath.Root("content"), nil
		}
		data = []byte(content.ValueString())
	case !contentB64.IsNull():
		if contentB64.IsUnknown() {
			return nil, "", true, pPath.Root("content_base64"), nil
		}
		data, err = base64.StdEncoding.DecodeString(contentB64.ValueString())
		if err != nil {
			return nil, "", false, pPath.Root("content_base64"), fmt.Errorf("decode content_base64: %w", err)
		}
	case !sourceFile.IsNull():
		if sourceFile.IsUnknown() {
			return nil, "", true, pPath.Root("source_file"), nil
		}
		data, err = os.ReadFile(sourceFile.ValueString())
		if err != nil {
			return nil, "", false, pPath.Root("source_file"), fmt.Errorf("read source_file %q: %w", sourceFile.ValueString(), err)
		}
	default:
		return nil, "", false, pPath.Empty(), fmt.Errorf("exactly one of content, content_base64, or source_file must be specified")
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), false, pPath.Empty(), nil
}

func applyContentSHA256Plan(ctx context.Context, content, contentB64, sourceFile types.String, plan *tfsdk.Plan, diags *diag.Diagnostics) {
	_, shaHex, unknown, attrPath, err := readAndHashFileContent(content, contentB64, sourceFile)
	if err != nil {
		diags.AddAttributeError(attrPath, "Unable to compute content_sha256", err.Error())
		return
	}
	if unknown {
		diags.Append(plan.SetAttribute(ctx, pPath.Root("content_sha256"), types.StringUnknown())...)
		return
	}
	diags.Append(plan.SetAttribute(ctx, pPath.Root("content_sha256"), types.StringValue(shaHex))...)
}

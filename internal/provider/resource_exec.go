package provider

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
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
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
)

const (
	defaultExecRetryTimeout = "2m"
	defaultExecRetryEvery   = "3s"
	defaultWakeTimeout      = 5 * time.Minute
)

var (
	_ resource.Resource              = &execResource{}
	_ resource.ResourceWithConfigure = &execResource{}
)

type execResource struct {
	data *ProviderData
}

type execResourceModel struct {
	ID                 types.String `tfsdk:"id"`
	Sandbox            types.String `tfsdk:"sandbox"`
	Cmd                types.List   `tfsdk:"cmd"`
	Workdir            types.String `tfsdk:"workdir"`
	Env                types.Map    `tfsdk:"env"`
	Stdin              types.String `tfsdk:"stdin"`
	Triggers           types.Map    `tfsdk:"triggers"`
	CommandTimeoutMS   types.Int64  `tfsdk:"command_timeout_ms"`
	FailOnNonZero      types.Bool   `tfsdk:"fail_on_non_zero"`
	RetryUntilExitZero types.Bool   `tfsdk:"retry_until_exit_zero"`
	RetryTimeout       types.String `tfsdk:"retry_timeout"`
	RetryInterval      types.String `tfsdk:"retry_interval"`
	WakeIfSuspended    types.Bool   `tfsdk:"wake_if_suspended"`
	SensitiveOutput    types.Bool   `tfsdk:"sensitive_output"`
	StoreOutput        types.Bool   `tfsdk:"store_output"`
	ExitCode           types.Int64  `tfsdk:"exit_code"`
	Stdout             types.String `tfsdk:"stdout"`
	Stderr             types.String `tfsdk:"stderr"`
	SensitiveStdout    types.String `tfsdk:"sensitive_stdout"`
	SensitiveStderr    types.String `tfsdk:"sensitive_stderr"`
}

// NewExecResource returns a new islet_exec resource instance.
func NewExecResource() resource.Resource {
	return &execResource{}
}

func (r *execResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_exec"
}

func (r *execResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Runs a one-shot command inside an `islet_sandbox` via `POST /v1/sandboxes/{slug}/exec`. Execution runs on `Create` and re-runs via replacement whenever execution inputs (`sandbox`, `cmd`, `workdir`, `env`, `stdin`, `triggers`, `sensitive_output`, `store_output`) change. `Read` checks sandbox existence (`404` removes the resource from state so the next apply re-runs it) without waking suspended sandboxes. `Delete` is a state-only no-op.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Unique identifier (UUID v4) generated for this execution.",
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
			"cmd": schema.ListAttribute{
				ElementType:         types.StringType,
				Required:            true,
				MarkdownDescription: "Command and arguments to execute (must contain at least one element). Changing this forces a new resource to be created.",
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
				},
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
				MarkdownDescription: "Optional environment variables passed to the command. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
			},
			"stdin": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Optional sensitive input written to command `stdin`. Scrubbed from error diagnostics. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"triggers": schema.MapAttribute{
				ElementType:         types.StringType,
				Optional:            true,
				MarkdownDescription: "Arbitrary map of string values that forces replacement (re-execution) when changed.",
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.RequiresReplace(),
				},
			},
			"command_timeout_ms": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Optional per-command execution timeout in milliseconds (at least `1`). Does not force replacement when changed.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
			"fail_on_non_zero": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Fail resource creation if the command exits with a non-zero exit code (when `retry_until_exit_zero = false`). Defaults to `true`. Does not force replacement when changed.",
			},
			"retry_until_exit_zero": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Retry execution until `exit_code == 0` or `retry_timeout` elapses, retrying across both non-zero exit codes and transient errors (`409 invalid_state`, `429`, `502`, `503`, `504`, and network timeouts). Defaults to `false`. Does not force replacement when changed.",
			},
			"retry_timeout": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultExecRetryTimeout),
				MarkdownDescription: "Maximum Go duration to keep retrying when `retry_until_exit_zero = true`. Defaults to `2m`. Does not force replacement when changed.",
				Validators: []validator.String{
					positiveDurationValidator{},
				},
			},
			"retry_interval": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultExecRetryEvery),
				MarkdownDescription: "Delay between retry attempts (honoring larger `Retry-After` headers when present) when `retry_until_exit_zero = true`. Defaults to `3s`. Does not force replacement when changed.",
				Validators: []validator.String{
					positiveDurationValidator{},
				},
			},
			"wake_if_suspended": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Automatically call `POST /v1/sandboxes/{slug}/wake` and wait for `running` status if exec returns HTTP `409 invalid_state`. Defaults to `true`. Does not force replacement when changed.",
			},
			"sensitive_output": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "When `true` (and `store_output = true`), stores output only in `sensitive_stdout` and `sensitive_stderr` and leaves `stdout` and `stderr` empty. Also suppresses raw `stderr` from failure diagnostics. Defaults to `false`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"store_output": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "When `false`, discards command output from state (all four output attributes are set to `\"\"`). Defaults to `true`. Changing this forces a new resource to be created.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"exit_code": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Exit code returned by the command.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
			},
			"stdout": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Command standard output when `store_output = true` and `sensitive_output = false`; otherwise `\"\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"stderr": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Command standard error when `store_output = true` and `sensitive_output = false`; otherwise `\"\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sensitive_stdout": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "Command standard output when `store_output = true` and `sensitive_output = true`; otherwise `\"\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"sensitive_stderr": schema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "Command standard error when `store_output = true` and `sensitive_output = true`; otherwise `\"\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *execResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.data = configureProviderData(req.ProviderData, &resp.Diagnostics)
}

func (r *execResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan execResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	execReq := client.ExecRequest{
		Workdir: plan.Workdir.ValueString(),
		Stdin:   plan.Stdin.ValueString(),
	}
	resp.Diagnostics.Append(plan.Cmd.ElementsAs(ctx, &execReq.Cmd, false)...)
	if !plan.Env.IsNull() && !plan.Env.IsUnknown() {
		resp.Diagnostics.Append(plan.Env.ElementsAs(ctx, &execReq.Env, false)...)
	}
	if !plan.CommandTimeoutMS.IsNull() && !plan.CommandTimeoutMS.IsUnknown() {
		execReq.TimeoutMS = plan.CommandTimeoutMS.ValueInt64()
	}
	if resp.Diagnostics.HasError() {
		return
	}

	slug := plan.Sandbox.ValueString()
	wakeIfSuspended := plan.WakeIfSuspended.ValueBool()
	sensitiveOutput := plan.SensitiveOutput.ValueBool()
	secrets := execScrubValues(r.data.APIKey, execReq.Stdin)

	var (
		execResp *client.ExecResponse
		err      error
	)

	if plan.RetryUntilExitZero.ValueBool() {
		retryTimeout, parseErr := time.ParseDuration(plan.RetryTimeout.ValueString())
		if parseErr != nil {
			resp.Diagnostics.AddError("Invalid retry_timeout", parseErr.Error())
			return
		}
		retryInterval, parseErr := time.ParseDuration(plan.RetryInterval.ValueString())
		if parseErr != nil {
			resp.Diagnostics.AddError("Invalid retry_interval", parseErr.Error())
			return
		}
		execResp, err = r.execWithRetry(ctx, slug, execReq, wakeIfSuspended, sensitiveOutput, retryTimeout, retryInterval, secrets)
		if err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error executing command in islet sandbox", err, secrets...)
			return
		}
	} else {
		execResp, err = r.execOnceWithAutoWake(ctx, slug, execReq, wakeIfSuspended)
		if err != nil {
			scrubDiagnosticError(&resp.Diagnostics, "Error executing command in islet sandbox", err, secrets...)
			return
		}
		if execResp.ExitCode != 0 && plan.FailOnNonZero.ValueBool() {
			resp.Diagnostics.AddError(
				"Islet sandbox command failed",
				formatExecFailure(execResp.ExitCode, execResp.Stderr, sensitiveOutput, secrets...),
			)
			return
		}
	}

	id, err := newUUIDv4()
	if err != nil {
		resp.Diagnostics.AddError("Error generating islet_exec ID", err.Error())
		return
	}

	stdout, stderr, sensStdout, sensStderr := "", "", "", ""
	if plan.StoreOutput.ValueBool() {
		if sensitiveOutput {
			sensStdout = execResp.Stdout
			sensStderr = execResp.Stderr
		} else {
			stdout = execResp.Stdout
			stderr = execResp.Stderr
		}
	}

	plan.ID = types.StringValue(id)
	plan.ExitCode = types.Int64Value(int64(execResp.ExitCode))
	plan.Stdout = types.StringValue(stdout)
	plan.Stderr = types.StringValue(stderr)
	plan.SensitiveStdout = types.StringValue(sensStdout)
	plan.SensitiveStderr = types.StringValue(sensStderr)

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *execResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state execResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if _, err := r.data.Client.GetSandbox(ctx, state.Sandbox.ValueString()); err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		scrubDiagnosticError(&resp.Diagnostics, "Error checking islet sandbox for islet_exec", err, execScrubValues(r.data.APIKey, state.Stdin.ValueString())...)
	}
}

func (r *execResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state execResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Only non-replacing retry/behavior knobs reach Update; preserve recorded outputs in state.
	plan.ID = state.ID
	plan.ExitCode = state.ExitCode
	plan.Stdout = state.Stdout
	plan.Stderr = state.Stderr
	plan.SensitiveStdout = state.SensitiveStdout
	plan.SensitiveStderr = state.SensitiveStderr

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *execResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	// One-shot command execution has no remote resource to delete.
}

func (r *execResource) execOnceWithAutoWake(ctx context.Context, slug string, req client.ExecRequest, wakeIfSuspended bool) (*client.ExecResponse, error) {
	resp, err := r.data.Client.ExecSandbox(ctx, slug, req)
	if err != nil && isInvalidState(err) && wakeIfSuspended {
		if wakeErr := wakeAndWaitForRunning(ctx, r.data.Client, slug, defaultWakeTimeout); wakeErr != nil {
			return nil, wakeErr
		}
		return r.data.Client.ExecSandbox(ctx, slug, req)
	}
	return resp, err
}

func (r *execResource) execWithRetry(
	ctx context.Context,
	slug string,
	req client.ExecRequest,
	wakeIfSuspended bool,
	sensitiveOutput bool,
	retryTimeout time.Duration,
	retryInterval time.Duration,
	secrets []string,
) (*client.ExecResponse, error) {
	deadline := time.Now().Add(retryTimeout)
	retryCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var (
		lastResp      *client.ExecResponse
		lastErr       error
		wokeThisCycle bool
	)

	for {
		if retryCtx.Err() != nil {
			return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
		}

		resp, err := r.data.Client.ExecSandbox(retryCtx, slug, req)
		if err == nil && resp.ExitCode == 0 {
			return resp, nil
		}

		if err == nil {
			wokeThisCycle = false
			lastResp = resp
			lastErr = nil
		} else {
			if ctx.Err() != nil {
				return nil, err
			}
			if ctx.Err() == nil && retryCtx.Err() != nil && (lastResp != nil || lastErr != nil) {
				return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
			}
			lastResp = nil
			lastErr = err

			if !isTransientExecError(err) {
				return nil, err
			}

			if isInvalidState(err) && wakeIfSuspended && !wokeThisCycle {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
				}
				if wakeErr := wakeAndWaitForRunning(retryCtx, r.data.Client, slug, remaining); wakeErr == nil {
					wokeThisCycle = true
					continue
				} else if ctx.Err() != nil {
					return nil, wakeErr
				} else if ctx.Err() == nil && retryCtx.Err() != nil && (lastResp != nil || lastErr != nil) {
					return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
				} else if !isTransientExecError(wakeErr) && !errors.Is(wakeErr, context.DeadlineExceeded) {
					return nil, wakeErr
				} else {
					lastErr = wakeErr
				}
			}
			wokeThisCycle = false
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
		}

		wait := retryInterval
		var apiErr *client.APIError
		if errors.As(lastErr, &apiErr) && apiErr.RetryAfter > 0 {
			if retryAfter := time.Duration(apiErr.RetryAfter) * time.Second; retryAfter > wait {
				wait = retryAfter
			}
		}
		if wait > remaining {
			wait = remaining
		}

		timer := time.NewTimer(wait)
		select {
		case <-retryCtx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, formatExecRetryTimeout(ctx, retryTimeout, lastResp, lastErr, sensitiveOutput, secrets...)
		case <-timer.C:
		}
	}
}

func wakeAndWaitForRunning(ctx context.Context, c *client.Client, slug string, timeout time.Duration) error {
	sb, err := c.WakeSandbox(ctx, slug)
	if err != nil {
		return err
	}
	sr := &sandboxResource{data: &ProviderData{Client: c}}
	_, err = sr.waitForSandboxRunning(ctx, sb, timeout)
	return err
}

func isInvalidState(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && apiErr.Code == "invalid_state"
}

func isTransientExecError(err error) bool {
	if isInvalidState(err) {
		return true
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Status {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		default:
			return false
		}
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func execScrubValues(apiKey, stdin string) []string {
	if stdin == "" {
		return []string{apiKey}
	}
	return []string{apiKey, stdin}
}

func formatExecFailure(exitCode int, stderr string, sensitive bool, secrets ...string) string {
	if sensitive {
		return fmt.Sprintf("command exited with non-zero exit_code %d (stderr suppressed because sensitive_output = true)", exitCode)
	}
	msg := stderr
	for _, s := range secrets {
		msg = client.ScrubSecret(msg, s)
	}
	if msg == "" {
		return fmt.Sprintf("command exited with non-zero exit_code %d", exitCode)
	}
	return fmt.Sprintf("command exited with non-zero exit_code %d: %s", exitCode, msg)
}

func formatExecRetryTimeout(ctx context.Context, timeout time.Duration, lastResp *client.ExecResponse, lastErr error, sensitive bool, secrets ...string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if lastResp != nil {
		return fmt.Errorf("timed out after %s waiting for exit_code 0 (%s)", timeout, formatExecFailure(lastResp.ExitCode, lastResp.Stderr, sensitive, secrets...))
	}
	if lastErr != nil {
		msg := lastErr.Error()
		for _, s := range secrets {
			msg = client.ScrubSecret(msg, s)
		}
		return fmt.Errorf("timed out after %s waiting for exit_code 0 (last error: %s)", timeout, msg)
	}
	return fmt.Errorf("timed out after %s waiting for exit_code 0", timeout)
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

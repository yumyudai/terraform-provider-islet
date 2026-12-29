package provider

import (
	"fmt"
	"net/http"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/yumyudai/terraform-provider-islet/internal/client"
	"github.com/yumyudai/terraform-provider-islet/internal/testmock"
)

func TestAccExecResource(t *testing.T) {
	srv := testmock.NewServer(t)
	seedSandbox(t, srv, "default", "exec-sb")

	var execCalls atomic.Int32
	srv.SetExecHandler(func(_ string, req client.ExecRequest) (int, client.ExecResponse, error) {
		execCalls.Add(1)
		switch {
		case len(req.Cmd) >= 2 && req.Cmd[1] == "hello":
			return http.StatusOK, client.ExecResponse{
				ExitCode: 0,
				Stdout:   "hello out\n",
				Stderr:   "hello err\n",
			}, nil
		case len(req.Cmd) >= 2 && req.Cmd[1] == "hello2":
			return http.StatusOK, client.ExecResponse{
				ExitCode: 0,
				Stdout:   "hello2 out\n",
				Stderr:   "",
			}, nil
		default:
			return http.StatusOK, client.ExecResponse{ExitCode: 0}, nil
		}
	})

	normalCfg := testProviderConfig(srv) + `
resource "islet_exec" "run" {
  sandbox = "exec-sb"
  cmd     = ["echo", "hello"]
  workdir = "/tmp"
  env = {
    FOO = "bar"
  }
  triggers = {
    rev = "1"
  }
}
`

	knobUpdateCfg := testProviderConfig(srv) + `
resource "islet_exec" "run" {
  sandbox               = "exec-sb"
  cmd                   = ["echo", "hello"]
  workdir               = "/tmp"
  env = {
    FOO = "bar"
  }
  triggers = {
    rev = "1"
  }
  fail_on_non_zero      = false
  retry_interval        = "5s"
  retry_timeout         = "3m"
  command_timeout_ms    = 15000
  wake_if_suspended     = false
  retry_until_exit_zero = false
}
`

	triggerReplaceCfg := testProviderConfig(srv) + `
resource "islet_exec" "run" {
  sandbox               = "exec-sb"
  cmd                   = ["echo", "hello"]
  workdir               = "/tmp"
  env = {
    FOO = "bar"
  }
  triggers = {
    rev = "2"
  }
  fail_on_non_zero      = false
  retry_interval        = "5s"
  retry_timeout         = "3m"
  command_timeout_ms    = 15000
  wake_if_suspended     = false
  retry_until_exit_zero = false
}
`

	cmdReplaceCfg := testProviderConfig(srv) + `
resource "islet_exec" "run" {
  sandbox               = "exec-sb"
  cmd                   = ["echo", "hello2"]
  workdir               = "/tmp"
  env = {
    FOO = "bar"
  }
  triggers = {
    rev = "2"
  }
  fail_on_non_zero      = false
  retry_interval        = "5s"
  retry_timeout         = "3m"
  command_timeout_ms    = 15000
  wake_if_suspended     = false
  retry_until_exit_zero = false
}
`

	var firstID, secondID, thirdID string
	var callsAfterCreate int32

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config: normalCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("islet_exec.run", "id"),
					resource.TestCheckResourceAttr("islet_exec.run", "exit_code", "0"),
					resource.TestCheckResourceAttr("islet_exec.run", "stdout", "hello out\n"),
					resource.TestCheckResourceAttr("islet_exec.run", "stderr", "hello err\n"),
					resource.TestCheckResourceAttr("islet_exec.run", "sensitive_stdout", ""),
					resource.TestCheckResourceAttr("islet_exec.run", "sensitive_stderr", ""),
					resource.TestCheckResourceAttr("islet_exec.run", "fail_on_non_zero", "true"),
					resource.TestCheckResourceAttr("islet_exec.run", "retry_until_exit_zero", "false"),
					resource.TestCheckResourceAttr("islet_exec.run", "retry_timeout", "2m"),
					resource.TestCheckResourceAttr("islet_exec.run", "retry_interval", "3s"),
					resource.TestCheckResourceAttr("islet_exec.run", "wake_if_suspended", "true"),
					resource.TestCheckResourceAttr("islet_exec.run", "sensitive_output", "false"),
					resource.TestCheckResourceAttr("islet_exec.run", "store_output", "true"),
					func(s *terraform.State) error {
						firstID = s.RootModule().Resources["islet_exec.run"].Primary.ID
						callsAfterCreate = execCalls.Load()
						return nil
					},
				),
			},
			// No-op re-plan.
			{
				Config:             normalCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Updating retry/behavior knobs updates in place without re-running exec.
			{
				Config: knobUpdateCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPtr("islet_exec.run", "id", &firstID),
					resource.TestCheckResourceAttr("islet_exec.run", "fail_on_non_zero", "false"),
					resource.TestCheckResourceAttr("islet_exec.run", "retry_interval", "5s"),
					resource.TestCheckResourceAttr("islet_exec.run", "command_timeout_ms", "15000"),
					resource.TestCheckResourceAttr("islet_exec.run", "stdout", "hello out\n"),
					func(_ *terraform.State) error {
						if got := execCalls.Load(); got != callsAfterCreate {
							return fmt.Errorf("expected knob update not to re-run exec (calls %d -> %d)", callsAfterCreate, got)
						}
						return nil
					},
				),
			},
			// Changing triggers forces replacement and re-runs exec.
			{
				Config: triggerReplaceCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					func(s *terraform.State) error {
						secondID = s.RootModule().Resources["islet_exec.run"].Primary.ID
						if secondID == firstID {
							return fmt.Errorf("expected triggers change to replace resource (id stayed %q)", secondID)
						}
						if got := execCalls.Load(); got <= callsAfterCreate {
							return fmt.Errorf("expected triggers change to re-run exec (calls stayed %d)", got)
						}
						callsAfterCreate = execCalls.Load()
						return nil
					},
				),
			},
			// Changing cmd forces replacement and updates stdout.
			{
				Config: cmdReplaceCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.run", "stdout", "hello2 out\n"),
					func(s *terraform.State) error {
						thirdID = s.RootModule().Resources["islet_exec.run"].Primary.ID
						if thirdID == secondID {
							return fmt.Errorf("expected cmd change to replace resource (id stayed %q)", thirdID)
						}
						return nil
					},
				),
			},
			// Sandbox 404 on Read removes resource from state so re-apply re-runs it.
			{
				PreConfig: func() {
					srv.DeleteSandboxOutOfBand("exec-sb")
				},
				Config:             cmdReplaceCfg,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func TestAccExecResourceFailureWakeRetryAndSensitivity(t *testing.T) {
	srv := testmock.NewServer(t)
	seedSandbox(t, srv, "default", "exec-ops")

	apiKey := srv.APIKey()
	stdinSecret := "super-secret-stdin-value"

	var retryAttempt atomic.Int32
	srv.SetExecHandler(func(_ string, req client.ExecRequest) (int, client.ExecResponse, error) {
		switch req.Cmd[0] {
		case "fail":
			return http.StatusOK, client.ExecResponse{
				ExitCode: 2,
				Stdout:   "partial",
				Stderr:   "boom api=" + apiKey + " stdin=" + stdinSecret,
			}, nil
		case "retry":
			n := retryAttempt.Add(1)
			switch n {
			case 1:
				return http.StatusServiceUnavailable, client.ExecResponse{Stderr: "temporary overload"}, nil
			case 2:
				return http.StatusOK, client.ExecResponse{ExitCode: 1, Stderr: "not ready yet"}, nil
			default:
				return http.StatusOK, client.ExecResponse{ExitCode: 0, Stdout: "ready on attempt 3"}, nil
			}
		case "wake":
			return http.StatusOK, client.ExecResponse{ExitCode: 0, Stdout: "woke up"}, nil
		case "secret":
			return http.StatusOK, client.ExecResponse{ExitCode: 0, Stdout: "kubeconfig-yaml", Stderr: "secret-warn"}, nil
		case "discard":
			return http.StatusOK, client.ExecResponse{ExitCode: 0, Stdout: "noisy-out", Stderr: "noisy-err"}, nil
		default:
			return http.StatusOK, client.ExecResponse{ExitCode: 0}, nil
		}
	})

	failDefaultCfg := testProviderConfig(srv) + fmt.Sprintf(`
resource "islet_exec" "bad" {
  sandbox = "exec-ops"
  cmd     = ["fail"]
  stdin   = %q
}
`, stdinSecret)

	failAllowedCfg := testProviderConfig(srv) + `
resource "islet_exec" "bad" {
  sandbox          = "exec-ops"
  cmd              = ["fail"]
  fail_on_non_zero = false
}
`

	retryCfg := testProviderConfig(srv) + `
resource "islet_exec" "wait" {
  sandbox               = "exec-ops"
  cmd                   = ["retry"]
  retry_until_exit_zero = true
  retry_timeout         = "5s"
  retry_interval        = "20ms"
}
`

	wakeCfg := testProviderConfig(srv) + `
resource "islet_exec" "woken" {
  sandbox           = "exec-ops"
  cmd               = ["wake"]
  wake_if_suspended = true
}
`

	sensitiveCfg := testProviderConfig(srv) + `
resource "islet_exec" "sens" {
  sandbox          = "exec-ops"
  cmd              = ["secret"]
  sensitive_output = true
}
`

	discardCfg := testProviderConfig(srv) + `
resource "islet_exec" "noisy" {
  sandbox      = "exec-ops"
  cmd          = ["discard"]
  store_output = false
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			// Default fail_on_non_zero = true fails Create with exit_code and scrubbed stderr.
			{
				Config:      failDefaultCfg,
				ExpectError: regexp.MustCompile(`(?s)exit_code 2.*boom api=\[REDACTED\]\s+stdin=\[REDACTED\]`),
			},
			// fail_on_non_zero = false succeeds and records exit_code == 2.
			{
				Config: failAllowedCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.bad", "exit_code", "2"),
					resource.TestCheckResourceAttr("islet_exec.bad", "stdout", "partial"),
				),
			},
			// retry_until_exit_zero retries across transient 503 and non-zero exit code until 0.
			{
				Config: retryCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.wait", "exit_code", "0"),
					resource.TestCheckResourceAttr("islet_exec.wait", "stdout", "ready on attempt 3"),
					func(_ *terraform.State) error {
						if got := retryAttempt.Load(); got != 3 {
							return fmt.Errorf("expected 3 exec attempts, got %d", got)
						}
						return nil
					},
				),
			},
			// wake_if_suspended = true auto-wakes a suspended sandbox returning 409 invalid_state.
			{
				PreConfig: func() {
					srv.SetSandboxStatus("exec-ops", "suspended", "", "")
				},
				Config: wakeCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.woken", "exit_code", "0"),
					resource.TestCheckResourceAttr("islet_exec.woken", "stdout", "woke up"),
					func(_ *terraform.State) error {
						if calls := srv.WakeCalls("exec-ops"); calls != 1 {
							return fmt.Errorf("expected 1 /wake call, got %d", calls)
						}
						return nil
					},
				),
			},
			// sensitive_output = true populates only sensitive_stdout/sensitive_stderr.
			{
				Config: sensitiveCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.sens", "stdout", ""),
					resource.TestCheckResourceAttr("islet_exec.sens", "stderr", ""),
					resource.TestCheckResourceAttr("islet_exec.sens", "sensitive_stdout", "kubeconfig-yaml"),
					resource.TestCheckResourceAttr("islet_exec.sens", "sensitive_stderr", "secret-warn"),
				),
			},
			// store_output = false leaves all 4 output strings empty.
			{
				Config: discardCfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("islet_exec.noisy", "stdout", ""),
					resource.TestCheckResourceAttr("islet_exec.noisy", "stderr", ""),
					resource.TestCheckResourceAttr("islet_exec.noisy", "sensitive_stdout", ""),
					resource.TestCheckResourceAttr("islet_exec.noisy", "sensitive_stderr", ""),
					resource.TestCheckResourceAttr("islet_exec.noisy", "exit_code", "0"),
				),
			},
		},
	})
}

func TestAccExecResourceRetryTimeoutPreservesLastFailure(t *testing.T) {
	srv := testmock.NewServer(t)
	seedSandbox(t, srv, "default", "exec-timeout-sb")

	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	var attempts atomic.Int32
	srv.SetExecHandler(func(_ string, _ client.ExecRequest) (int, client.ExecResponse, error) {
		if attempts.Add(1) == 1 {
			return http.StatusOK, client.ExecResponse{
				ExitCode: 1,
				Stderr:   "not ready yet",
			}, nil
		}
		// Hang past retry_timeout until cleanup releases the handler.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
		return http.StatusOK, client.ExecResponse{ExitCode: 0}, nil
	})

	cfg := testProviderConfig(srv) + `
resource "islet_exec" "slow" {
  sandbox               = "exec-timeout-sb"
  cmd                   = ["check"]
  retry_until_exit_zero = true
  retry_timeout         = "150ms"
  retry_interval        = "10ms"
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config:      cfg,
				ExpectError: regexp.MustCompile(`(?s)exit_code 1:\s+not ready yet`),
			},
		},
	})
}

func TestAccExecResourceValidation(t *testing.T) {
	srv := testmock.NewServer(t)

	emptyCmdCfg := testProviderConfig(srv) + `
resource "islet_exec" "bad" {
  sandbox = "exec-sb"
  cmd     = []
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories(t),
		Steps: []resource.TestStep{
			{
				Config:      emptyCmdCfg,
				ExpectError: regexp.MustCompile(`(?i)at least 1|Attribute cmd`),
			},
		},
	})
}

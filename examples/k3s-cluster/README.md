# k3s-cluster Reference Example

Composes `islet_vpc`, `islet_firewall_rule`, `islet_secret`, `islet_sandbox` (`nested_containers = true`), `islet_vpc_route`, and `islet_exec` into a multi-node `k3s` cluster inside an isolated islet.sh VPC.

> **Live-VM smoke-test note:** Exact `rancher/k3s` CLI flags (`--data-dir`, `--snapshotter`, cgroup settings, and scratch mount path) and the container binaries expected by the readiness check (`sh`, `awk`, `test`) are configurable via variables (`k3s_image`, `k3s_data_dir`, `k3s_snapshotter`, `k3s_server_extra_args`, `k3s_agent_extra_args`). Smoke-test these defaults on a single live VM before deploying larger clusters.

## Modes

### Mode A (default, `enable_vpn_router = false`)

- Creates an isolated VPC, intra-VPC allow rule, optional outbound rule (`allow_public_egress = true`), a generated `K3S_TOKEN` stored in `islet_secret.k3s_token` (secret names are unique per user account via `UNIQUE (user_id, name)`, so this example assumes one cluster per account unless customized), 1 control-plane sandbox (`tags = ["k8s", "cp"]`), and `var.workers` worker sandboxes (`tags = ["k8s", "worker"]`) joining `https://<cp_slug>.internal:6443`.
- Waits until `1 + var.workers` nodes report `Ready` using `islet_exec.wait_ready` (`retry_until_exit_zero = true`).
- Optionally runs `var.bootstrap_command` (for example installing Cilium or Helm charts) inside the control-plane sandbox.
- Reads `/etc/rancher/k3s/k3s.yaml` with `islet_exec.kubeconfig` (`sensitive_output = true`) and writes `var.kubeconfig_path` via `local_sensitive_file` using `sensitive_stdout` so cluster admin credentials never echo in plan/apply logs.
- Access the Kubernetes API server using the output `ssh_tunnel_command`:

```bash
export ISLET_API_KEY="islet_..."
tofu init
tofu apply

# In a separate terminal:
$(tofu output -raw ssh_tunnel_command)

# Then query the cluster:
KUBECONFIG=./kubeconfig kubectl get nodes
```

### Mode B (`enable_vpn_router = true`)

- Deploys an additional VPN router sandbox (`islet_sandbox.vpn_router[0]`, defaulting to `docker.io/tailscale/tailscale:stable`), binding an existing auth secret via either `var.vpn_auth_secret_name` (looked up with `data.islet_secret`) or `var.vpn_auth_secret_id`.
- Creates `islet_vpc_route` rules routing `var.vpn_client_cidrs` through `next_hop_sandbox = islet_sandbox.vpn_router[0].slug` and allows TCP `6443` from those CIDRs to sandboxes tagged `cp`.
- Rewrites `https://127.0.0.1:6443` in the generated kubeconfig file to `https://${islet_sandbox.cp.internal_ip}:6443`.

```hcl
enable_vpn_router    = true
vpn_auth_secret_name = "TS_AUTHKEY"
vpn_client_cidrs     = ["100.64.0.0/10"]
vpn_router_env = {
  TS_STATE_DIR = "/var/lib/tailscale"
}
```

> **Mode B TLS SAN note:** Because `islet_sandbox.cp.internal_ip` is allocated when `cp` is created, it cannot be interpolated into `islet_sandbox.cp.cmd` without creating a dependency cycle. In Mode B, this example automatically adds `--tls-san=${var.cp_slug}.internal` when `cp_slug` is set. Because changing `cmd` replaces the control-plane sandbox (which may allocate a new `internal_ip`), prefer updating the kubeconfig `server:` URL to `https://<cp_slug>.internal:6443` (with matching DNS resolution over your VPN) or passing a pre-allocated hostname/VIP via `k3s_server_extra_args = ["--tls-san=<hostname-or-ip>"]` for strict TLS verification.

## Security & State Notes

- `islet_exec.kubeconfig` sets `sensitive_output = true` and passes `sensitive_stdout` (never `stdout`) to `local_sensitive_file.kubeconfig` (`0600` permissions) to keep credentials out of terminal output.
- OpenTofu state still stores `sensitive_stdout`, `random_password.k3s_token.result`, and `islet_secret.k3s_token.value` as sensitive values; use an encrypted remote backend.
- `islet_exec`, `islet_workspace_file`, and `islet_sandbox_file` do not support `tofu import`.

# terraform-provider-islet

OpenTofu / Terraform provider (Protocol v6) for [islet.sh](https://islet.sh) microVM sandboxes, isolated `/24` VPCs, L3/L4 firewall rules, custom policy routes, shared workspaces, and write-only secrets.

## Requirements

- [OpenTofu](https://opentofu.org/) `>= 1.11.0` (required for write-only `islet_secret.value_wo` support) or Terraform `>= 1.11.0`
- Go `>= 1.27` (for building from source)
- An islet.sh API key

## Installation

```hcl
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    islet = {
      source = "yumyudai/islet"
    }
  }
}

provider "islet" {}
```

## Configuration & Environment Variables

Provider attributes may be set in the `provider "islet"` block or via environment variables:

| Attribute | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `api_key` | `ISLET_API_KEY` | *(required)* | Bearer API key for authenticating against the islet.sh API. |
| `api_url` | `ISLET_API_URL` | `https://islet.sh` | Base URL for the islet.sh API. |
| `ca_cert` | `ISLET_CA_CERT` | *(none)* | Path to a PEM-encoded CA certificate appended to the system root pool (for staging or self-signed clusters). |

## Resources & Data Sources

| Type | Importable | Notes |
| :--- | :--- | :--- |
| `islet_vpc` | `tofu import` (`<vpc_name_or_id>`) | Isolated per-user `/24` VPC. |
| `islet_firewall_rule` | `tofu import` (`<vpc>/<rule_id>`) | Prioritized tag-aware L3/L4 firewall rule (canonical IPv4 CIDRs). |
| `islet_vpc_route` | `tofu import` (`<vpc>/<route_id>`) | Custom policy route forwarding to a next-hop sandbox. |
| `islet_sandbox` | `tofu import` (`<slug>`) | MicroVM sandbox; `tags`, `secret_ids`, and `ports` update in place. |
| `islet_workspace` | `tofu import` (`<workspace_id>`) | Persistent shared virtiofs workspace volume. |
| `islet_secret` | `tofu import` (`<secret_id>`) | Write-only env secret (`value` or OpenTofu 1.11+ `value_wo` + `value_wo_version`). Import fetches metadata only. |
| `islet_exec` | Not supported | One-shot command execution (`Create` / replace on trigger change; `Delete` is state-only). |
| `islet_workspace_file` | Not supported | File upload into a workspace (`Delete` is state-only). |
| `islet_sandbox_file` | Not supported | Single-file POSIX tar copy into a sandbox (`Delete` is state-only). |
| `data.islet_vpc` | — | Look up a VPC by `id` or `name`. |
| `data.islet_sandbox` | — | Look up a sandbox by `slug` without waking it. |
| `data.islet_workspace` | — | Look up a workspace by `id` or `name`. |
| `data.islet_secret` | — | Look up secret metadata by `id` or `name`. |

Full generated documentation lives in [`docs/`](docs/).

## Examples

- [`examples/basic-vpc-sandbox/`](examples/basic-vpc-sandbox/) — VPC, firewall rules, sandbox, `islet_sandbox_file`, and ready-state `islet_exec`.
- [`examples/k3s-cluster/`](examples/k3s-cluster/) — Multi-node `k3s` reference module with Mode A (SSH tunnel, default) and optional Mode B (VPN router + `islet_vpc_route`).

## Local Development & `dev_overrides` Testing

Build the provider locally and point OpenTofu at your build directory via `dev_overrides`:

```bash
go build -o /tmp/islet-bin/terraform-provider-islet .

cat > /tmp/islet-dev.tofurc <<EOF
provider_installation {
  dev_overrides {
    "registry.opentofu.org/yumyudai/islet" = "/tmp/islet-bin"
  }
  direct {}
}
EOF

TF_CLI_CONFIG_FILE=/tmp/islet-dev.tofurc tofu plan
```

> With `dev_overrides` active, skip `tofu init` (or use a filesystem mirror as shown in CI/validation when `required_providers` also declares third-party providers such as `random` or `local`).

Run checks and regenerate Registry documentation:

```bash
go vet ./...
go test -race ./...
go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0 generate --provider-name islet
```

## Syncing the OpenAPI Snapshot

`openapi/openapi-public.json` holds a snapshot of the public islet.sh OpenAPI specification used by contract parity tests (`TestClientMatchesOpenAPISpec` in `internal/client/client_test.go`).

To refresh and verify against an updated API:

```bash
curl -fsSL https://islet.sh/openapi.json -o openapi/openapi-public.json
go test -v ./internal/client -run TestClientMatchesOpenAPISpec
```

Update `internal/client/` and affected `internal/provider/` schemas if the parity test reports added, removed, or changed paths/methods/fields.

## OpenTofu Registry Onboarding Checklist

1. Create the public GitHub repository `yumyudai/terraform-provider-islet` and push `main`.
2. Generate a dedicated GPG signing key for provider releases and store `GPG_PRIVATE_KEY` and `PASSPHRASE` as GitHub Actions repository secrets.
3. Push the initial release tag `v0.1.0` so the release workflow publishes multi-arch binaries, `SHA256SUMS`, `SHA256SUMS.sig`, and `terraform-provider-islet_<version>_manifest.json`.
4. Open a one-time PR to `opentofu/registry` adding `providers/y/yumyudai/islet.json` with the public GPG key. Subsequent `v*` tags sync automatically.

## License

[MIT](LICENSE)

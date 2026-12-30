<p align="center">
  <a href="https://islet.sh">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg" />
      <img src="assets/wordmark-light.svg" alt="islet.sh" width="220" />
    </picture>
  </a>
</p>

<h3 align="center">OpenTofu &amp; Terraform Provider for islet.sh</h3>

<p align="center">
  Declarative microVM sandboxes, isolated <code>/24</code> VPCs, L3/L4 firewall rules, custom policy routes, shared workspaces, and write-only secrets on <a href="https://islet.sh">islet.sh</a>.
</p>

<p align="center">
  <a href="https://github.com/yumyudai/terraform-provider-islet/actions/workflows/ci.yml"><img src="https://github.com/yumyudai/terraform-provider-islet/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="terraform-registry-manifest.json"><img src="https://img.shields.io/badge/Plugin_Protocol-v6-2d7a69.svg" alt="Plugin Protocol v6" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2d7a69.svg" alt="MIT License" /></a>
</p>

---

## Requirements

- [OpenTofu](https://opentofu.org/) `>= 1.11.0` (or Terraform `>= 1.11.0`) for write-only `islet_secret.value_wo` support
- An [islet.sh](https://islet.sh) API key (`ISLET_API_KEY`)
- Go `>= 1.27` (only when building from source)

## Quick Start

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

resource "islet_vpc" "lab" {
  name = "lab"
}

resource "islet_sandbox" "app" {
  vpc       = islet_vpc.lab.name
  oci_image = "docker.io/library/alpine:3.21"
  vcpu      = 1
  ram_mb    = 512
  disk_mb   = 4096
  cmd       = ["sleep", "infinity"]
  tags      = ["app"]
}

resource "islet_exec" "ready" {
  sandbox               = islet_sandbox.app.slug
  cmd                   = ["uname", "-a"]
  retry_until_exit_zero = true
}
```

```bash
export ISLET_API_KEY="islet_..."
tofu init
tofu apply
```

## Configuration

Set provider attributes in the `provider "islet"` block or via environment variables:

| Attribute | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `api_key` | `ISLET_API_KEY` | *(required)* | Bearer API key for authenticating against the islet.sh API. |
| `api_url` | `ISLET_API_URL` | `https://islet.sh` | Base URL for the islet.sh API. |
| `ca_cert` | `ISLET_CA_CERT` | *(none)* | Path to a PEM-encoded CA certificate appended to the system root pool (for staging or self-signed clusters). |

## Resources & Data Sources

| Type | Importable | Description |
| :--- | :--- | :--- |
| [`islet_vpc`](docs/resources/vpc.md) | `tofu import` (`<vpc_name_or_id>`) | Isolated per-user `/24` VPC. |
| [`islet_firewall_rule`](docs/resources/firewall_rule.md) | `tofu import` (`<vpc>/<rule_id>`) | Prioritized tag-aware L3/L4 firewall rule (canonical IPv4 CIDRs). |
| [`islet_vpc_route`](docs/resources/vpc_route.md) | `tofu import` (`<vpc>/<route_id>`) | Custom policy route forwarding traffic to a next-hop sandbox. |
| [`islet_sandbox`](docs/resources/sandbox.md) | `tofu import` (`<slug>`) | MicroVM sandbox; `tags`, `secret_ids`, and `ports` update in place. |
| [`islet_workspace`](docs/resources/workspace.md) | `tofu import` (`<workspace_id>`) | Persistent shared virtiofs workspace volume. |
| [`islet_secret`](docs/resources/secret.md) | `tofu import` (`<secret_id>`) | Write-only env secret (`value` or OpenTofu 1.11+ `value_wo` + `value_wo_version`). Import fetches metadata only. |
| [`islet_exec`](docs/resources/exec.md) | — | One-shot command execution and readiness polling (`Delete` is state-only). |
| [`islet_workspace_file`](docs/resources/workspace_file.md) | — | File upload into a shared workspace (`Delete` is state-only). |
| [`islet_sandbox_file`](docs/resources/sandbox_file.md) | — | Single-file POSIX tar copy into a sandbox (`Delete` is state-only). |
| [`data.islet_vpc`](docs/data-sources/vpc.md) | — | Look up a VPC by `id` or `name`. |
| [`data.islet_sandbox`](docs/data-sources/sandbox.md) | — | Look up a sandbox by `slug` without waking it. |
| [`data.islet_workspace`](docs/data-sources/workspace.md) | — | Look up a workspace by `id` or `name`. |
| [`data.islet_secret`](docs/data-sources/secret.md) | — | Look up secret metadata by `id` or `name`. |

See [`docs/`](docs/index.md) for full schema reference.

## Examples

- [`examples/basic-vpc-sandbox/`](examples/basic-vpc-sandbox/) — VPC, firewall rules, sandbox, `islet_sandbox_file`, and ready-state `islet_exec`.
- [`examples/k3s-cluster/`](examples/k3s-cluster/) — Multi-node `k3s` reference module with Mode A (SSH tunnel, default) and optional Mode B (VPN router + `islet_vpc_route`).

## Local Development

### `dev_overrides`

Build the provider locally and point OpenTofu at the build directory:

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

> With `dev_overrides` active, skip `tofu init` (or use a local filesystem mirror as in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) when a configuration also declares third-party providers such as `random` or `local`).

### Tests & Docs

```bash
go vet ./...
TF_ACC_TERRAFORM_PATH="$(command -v tofu)" go test -race -count=1 ./...
```

### Syncing the OpenAPI Snapshot

`openapi/openapi-public.json` tracks the public islet.sh OpenAPI specification and is checked by `TestClientMatchesOpenAPISpec` in [`internal/client/client_test.go`](internal/client/client_test.go):

```bash
curl -fsSL https://islet.sh/openapi.json -o openapi/openapi-public.json
go test -v ./internal/client -run TestClientMatchesOpenAPISpec
```

Update `internal/client/` and any affected `internal/provider/` schemas if the parity test reports added, removed, or changed endpoints or fields.

## License

[MIT](LICENSE)

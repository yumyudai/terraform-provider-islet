terraform {
  required_version = ">= 1.11.0"

  required_providers {
    islet = {
      source = "yumyudai/islet"
    }
    random = {
      source = "hashicorp/random"
    }
    local = {
      source = "hashicorp/local"
    }
  }
}

# Reads ISLET_API_KEY, and optionally ISLET_API_URL and ISLET_CA_CERT, from the environment.
provider "islet" {}

data "islet_secret" "vpn_auth" {
  count = var.enable_vpn_router && var.vpn_auth_secret_name != null ? 1 : 0
  name  = var.vpn_auth_secret_name
}

locals {
  vpn_router_secret_ids = var.enable_vpn_router ? compact([
    var.vpn_auth_secret_id,
    var.vpn_auth_secret_name != null ? data.islet_secret.vpn_auth[0].id : null,
  ]) : []
}

resource "islet_vpc" "k3s" {
  name = var.vpc_name
}

resource "islet_firewall_rule" "intra_vpc" {
  vpc      = islet_vpc.k3s.name
  name     = "allow-intra-vpc"
  priority = 100
  action   = "allow"
  protocol = "any"

  source = {
    self = true
  }

  destination = {
    self = true
  }
}

resource "islet_firewall_rule" "vpn_api_ingress" {
  count = var.enable_vpn_router ? length(var.vpn_client_cidrs) : 0

  vpc      = islet_vpc.k3s.name
  name     = "allow-vpn-k8s-api-${count.index}"
  priority = 150 + count.index
  action   = "allow"
  protocol = "tcp"
  ports    = ["6443"]

  source = {
    cidr = var.vpn_client_cidrs[count.index]
  }

  destination = {
    self = true
    tag  = "cp"
  }
}

resource "islet_firewall_rule" "egress_public" {
  count = var.allow_public_egress ? 1 : 0

  vpc      = islet_vpc.k3s.name
  name     = "allow-public-egress"
  priority = 200
  action   = "allow"
  protocol = "any"

  source = {
    self = true
  }

  destination = {
    public = true
  }
}

resource "random_password" "k3s_token" {
  length  = 32
  special = false
}

resource "islet_secret" "k3s_token" {
  name  = "K3S_TOKEN"
  value = random_password.k3s_token.result
}

resource "islet_sandbox" "cp" {
  slug      = var.cp_slug
  vpc       = islet_vpc.k3s.name
  oci_image = var.k3s_image
  cmd = concat(
    [
      "server",
      "--data-dir=${var.k3s_data_dir}",
      "--snapshotter=${var.k3s_snapshotter}",
    ],
    var.enable_vpn_router && var.cp_slug != null ? ["--tls-san=${var.cp_slug}.internal"] : [],
    var.k3s_server_extra_args,
  )
  vcpu                 = var.cp_vcpu
  ram_mb               = var.cp_ram_mb
  disk_mb              = var.cp_disk_mb
  always_on            = true
  nested_containers    = true
  container_scratch_mb = var.container_scratch_mb
  tags                 = ["k8s", "cp"]
  secret_ids           = [islet_secret.k3s_token.id]

  depends_on = [
    islet_firewall_rule.intra_vpc,
    islet_firewall_rule.egress_public,
  ]
}

resource "islet_sandbox" "worker" {
  count = var.workers

  slug      = var.cp_slug != null ? "${var.cp_slug}-worker-${count.index + 1}" : null
  vpc       = islet_vpc.k3s.name
  oci_image = var.k3s_image
  cmd = concat(
    [
      "agent",
      "--data-dir=${var.k3s_data_dir}",
      "--snapshotter=${var.k3s_snapshotter}",
    ],
    var.k3s_agent_extra_args,
  )
  env = {
    K3S_URL = "https://${islet_sandbox.cp.slug}.internal:6443"
  }
  vcpu                 = var.worker_vcpu
  ram_mb               = var.worker_ram_mb
  disk_mb              = var.worker_disk_mb
  always_on            = true
  nested_containers    = true
  container_scratch_mb = var.container_scratch_mb
  tags                 = ["k8s", "worker"]
  secret_ids           = [islet_secret.k3s_token.id]

  depends_on = [
    islet_firewall_rule.intra_vpc,
    islet_firewall_rule.egress_public,
  ]
}

# Mode B (optional): VPN router sandbox + custom VPC routes for client CIDRs.
resource "islet_sandbox" "vpn_router" {
  count = var.enable_vpn_router ? 1 : 0

  slug       = var.cp_slug != null ? "${var.cp_slug}-vpn" : null
  vpc        = islet_vpc.k3s.name
  oci_image  = var.vpn_router_image
  cmd        = var.vpn_router_cmd
  env        = length(var.vpn_router_env) > 0 ? var.vpn_router_env : null
  vcpu       = 1
  ram_mb     = 512
  disk_mb    = 2048
  always_on  = true
  tags       = ["k8s", "vpn-router"]
  secret_ids = length(local.vpn_router_secret_ids) > 0 ? local.vpn_router_secret_ids : null

  depends_on = [
    islet_firewall_rule.intra_vpc,
    islet_firewall_rule.egress_public,
  ]
}

resource "islet_vpc_route" "vpn_clients" {
  count = var.enable_vpn_router ? length(var.vpn_client_cidrs) : 0

  vpc              = islet_vpc.k3s.name
  name             = "vpn-client-${count.index}"
  destination_cidr = var.vpn_client_cidrs[count.index]
  next_hop_sandbox = islet_sandbox.vpn_router[0].slug
  source_tags      = ["k8s"]
}

resource "islet_exec" "wait_ready" {
  sandbox               = islet_sandbox.cp.slug
  cmd                   = ["sh", "-c", "ready=$(k3s kubectl get nodes --no-headers | awk '$2 == \"Ready\" { c++ } END { print c+0 }'); test \"$ready\" -eq ${1 + var.workers}"]
  retry_until_exit_zero = true
  retry_timeout         = var.ready_timeout
  retry_interval        = "5s"

  triggers = {
    cp_id      = islet_sandbox.cp.id
    worker_ids = join(",", islet_sandbox.worker[*].id)
  }
}

resource "islet_exec" "bootstrap" {
  count = var.bootstrap_command != null ? 1 : 0

  sandbox = islet_sandbox.cp.slug
  cmd     = ["sh", "-c", var.bootstrap_command]

  triggers = {
    ready_id = islet_exec.wait_ready.id
    command  = var.bootstrap_command
  }
}

# Read k3s.yaml with sensitive_output = true so cluster admin credentials never echo in logs.
resource "islet_exec" "kubeconfig" {
  sandbox          = islet_sandbox.cp.slug
  cmd              = ["cat", "/etc/rancher/k3s/k3s.yaml"]
  sensitive_output = true
  store_output     = true

  triggers = {
    ready_id = islet_exec.wait_ready.id
  }
}

resource "local_sensitive_file" "kubeconfig" {
  filename        = var.kubeconfig_path
  file_permission = "0600"
  content = var.enable_vpn_router ? replace(
    islet_exec.kubeconfig.sensitive_stdout,
    "https://127.0.0.1:6443",
    "https://${islet_sandbox.cp.internal_ip}:6443",
  ) : islet_exec.kubeconfig.sensitive_stdout
}

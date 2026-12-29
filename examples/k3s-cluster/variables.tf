variable "vpc_name" {
  description = "Name of the isolated VPC for the k3s cluster."
  type        = string
  default     = "k3s-demo"
}

variable "cp_slug" {
  description = "Optional slug prefix for the control-plane sandbox (workers use '<cp_slug>-worker-<n>' and VPN router uses '<cp_slug>-vpn'). Leave null to auto-generate."
  type        = string
  default     = "k3s-cp"
}

variable "workers" {
  description = "Number of k3s worker sandboxes to join to the control plane."
  type        = number
  default     = 1

  validation {
    condition     = var.workers >= 0 && floor(var.workers) == var.workers
    error_message = "workers must be a non-negative integer."
  }
}

variable "k3s_image" {
  description = "OCI image reference for k3s control-plane and worker sandboxes. Smoke-test exact version flags on a live VM before production use."
  type        = string
  default     = "docker.io/rancher/k3s:v1.32.3-k3s1"
}

variable "k3s_data_dir" {
  description = "Value passed to k3s --data-dir. Smoke-test on a live VM to confirm the nested container scratch mount path."
  type        = string
  default     = "/mnt/islet-container-scratch/k3s"
}

variable "k3s_snapshotter" {
  description = "Value passed to k3s --snapshotter (for example 'native' or 'overlayfs'). Smoke-test on a live VM."
  type        = string
  default     = "native"
}

variable "k3s_server_extra_args" {
  description = "Additional flags appended to the k3s server command (for example ['--tls-san=<cp_slug>.internal', '--disable=traefik'])."
  type        = list(string)
  default     = []
}

variable "k3s_agent_extra_args" {
  description = "Additional flags appended to the k3s agent command."
  type        = list(string)
  default     = []
}

variable "cp_vcpu" {
  description = "vCPU count for the control-plane sandbox (1-8)."
  type        = number
  default     = 2
}

variable "cp_ram_mb" {
  description = "Memory in MiB for the control-plane sandbox (1-16384)."
  type        = number
  default     = 2048
}

variable "cp_disk_mb" {
  description = "Root disk size in MiB for the control-plane sandbox (1-102400)."
  type        = number
  default     = 8192
}

variable "worker_vcpu" {
  description = "vCPU count for each worker sandbox (1-8)."
  type        = number
  default     = 2
}

variable "worker_ram_mb" {
  description = "Memory in MiB for each worker sandbox (1-16384)."
  type        = number
  default     = 2048
}

variable "worker_disk_mb" {
  description = "Root disk size in MiB for each worker sandbox (1-102400)."
  type        = number
  default     = 8192
}

variable "container_scratch_mb" {
  description = "Nested container scratch volume size in MiB for k3s sandboxes (1-102400)."
  type        = number
  default     = 10240
}

variable "allow_public_egress" {
  description = "Whether to allow outbound traffic from the VPC to the public internet (needed for pulling container images or connecting a VPN router)."
  type        = bool
  default     = true
}

variable "ready_timeout" {
  description = "Go duration to wait for all 1 + workers nodes to report Ready."
  type        = string
  default     = "5m"
}

variable "bootstrap_command" {
  description = "Optional shell command executed once inside the control-plane sandbox after all nodes are Ready (for example installing Cilium or Helm charts)."
  type        = string
  default     = null
}

variable "kubeconfig_path" {
  description = "Local filesystem path where the kubeconfig file is written via local_sensitive_file."
  type        = string
  default     = "./kubeconfig"
}

variable "enable_vpn_router" {
  description = "Enable Mode B: deploy a VPN router sandbox, add islet_vpc_route entries for vpn_client_cidrs, and rewrite kubeconfig to target cp.internal_ip."
  type        = bool
  default     = false
}

variable "vpn_router_image" {
  description = "OCI image reference for the optional Mode B VPN router sandbox (for example Tailscale or WireGuard)."
  type        = string
  default     = "docker.io/tailscale/tailscale:stable"
}

variable "vpn_router_cmd" {
  description = "Optional command override for the Mode B VPN router sandbox."
  type        = list(string)
  default     = null
}

variable "vpn_router_env" {
  description = "Optional non-sensitive environment variables passed to the Mode B VPN router sandbox."
  type        = map(string)
  default     = {}
}

variable "vpn_auth_secret_name" {
  description = "Optional name of an existing islet secret (looked up via data.islet_secret) to bind to the Mode B VPN router sandbox. Mutually exclusive with vpn_auth_secret_id."
  type        = string
  default     = null

  validation {
    condition     = !(var.vpn_auth_secret_name != null && var.vpn_auth_secret_id != null)
    error_message = "Set at most one of vpn_auth_secret_name or vpn_auth_secret_id."
  }
}

variable "vpn_auth_secret_id" {
  description = "Optional UUID of an existing islet secret to bind to the Mode B VPN router sandbox. Mutually exclusive with vpn_auth_secret_name."
  type        = string
  default     = null
}

variable "vpn_client_cidrs" {
  description = "Canonical IPv4 CIDRs (no host bits set, for example ['100.64.0.0/10']) routed through the Mode B VPN router sandbox and allowed to reach TCP/6443 on the control plane."
  type        = list(string)
  default     = []
}

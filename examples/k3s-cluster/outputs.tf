output "vpc_id" {
  description = "UUID of the k3s VPC."
  value       = islet_vpc.k3s.id
}

output "vpc_name" {
  description = "Name of the k3s VPC."
  value       = islet_vpc.k3s.name
}

output "vpc_cidr" {
  description = "Allocated IPv4 /24 CIDR block of the k3s VPC."
  value       = islet_vpc.k3s.cidr
}

output "cp_slug" {
  description = "Slug of the k3s control-plane sandbox."
  value       = islet_sandbox.cp.slug
}

output "cp_internal_ip" {
  description = "Private IPv4 address of the k3s control-plane sandbox inside the VPC."
  value       = islet_sandbox.cp.internal_ip
}

output "worker_slugs" {
  description = "Slugs of the k3s worker sandboxes."
  value       = islet_sandbox.worker[*].slug
}

output "worker_internal_ips" {
  description = "Private IPv4 addresses of the k3s worker sandboxes."
  value       = islet_sandbox.worker[*].internal_ip
}

output "vpn_router_slug" {
  description = "Slug of the Mode B VPN router sandbox, or null in Mode A."
  value       = var.enable_vpn_router ? islet_sandbox.vpn_router[0].slug : null
}

output "kubeconfig_path" {
  description = "Local path where the kubeconfig file was written."
  value       = local_sensitive_file.kubeconfig.filename
}

output "ssh_tunnel_command" {
  description = "Ready-to-run SSH port-forward command for Mode A access to the Kubernetes API server."
  value       = "ssh -N -L 6443:127.0.0.1:6443 ${islet_sandbox.cp.slug}@islet.sh"
}

output "vpc_id" {
  description = "UUID of the created VPC."
  value       = islet_vpc.demo.id
}

output "vpc_name" {
  description = "Name of the created VPC."
  value       = islet_vpc.demo.name
}

output "vpc_cidr" {
  description = "Allocated IPv4 /24 CIDR block of the VPC."
  value       = islet_vpc.demo.cidr
}

output "sandbox_id" {
  description = "UUID of the demo sandbox."
  value       = islet_sandbox.app.id
}

output "sandbox_slug" {
  description = "Slug of the demo sandbox."
  value       = islet_sandbox.app.slug
}

output "sandbox_internal_ip" {
  description = "Private IPv4 address of the demo sandbox inside the VPC."
  value       = islet_sandbox.app.internal_ip
}

output "ready_stdout" {
  description = "Output captured by the ready-state islet_exec check."
  value       = islet_exec.ready.stdout
}

output "ssh_command" {
  description = "SSH command to open a shell in the demo sandbox."
  value       = "ssh ${islet_sandbox.app.slug}@islet.sh"
}

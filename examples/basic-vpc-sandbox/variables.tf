variable "vpc_name" {
  description = "Name of the isolated VPC to create."
  type        = string
  default     = "basic-demo"
}

variable "sandbox_slug" {
  description = "Optional sandbox slug. Leave null to let islet.sh auto-generate one."
  type        = string
  default     = null
}

variable "oci_image" {
  description = "OCI image reference for the demo sandbox."
  type        = string
  default     = "docker.io/library/alpine:3.21"
}

variable "vcpu" {
  description = "Number of virtual CPUs for the sandbox (1-8)."
  type        = number
  default     = 1
}

variable "ram_mb" {
  description = "Memory in MiB for the sandbox (1-16384)."
  type        = number
  default     = 512
}

variable "disk_mb" {
  description = "Root disk size in MiB for the sandbox (1-102400)."
  type        = number
  default     = 2048
}

variable "allow_public_egress" {
  description = "Whether to allow outbound TCP/443 traffic to the public internet."
  type        = bool
  default     = false
}

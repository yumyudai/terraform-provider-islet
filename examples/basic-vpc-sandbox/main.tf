terraform {
  required_version = ">= 1.11.0"

  required_providers {
    islet = {
      source = "yumyudai/islet"
    }
  }
}

# Reads ISLET_API_KEY, and optionally ISLET_API_URL and ISLET_CA_CERT, from the environment.
provider "islet" {}

resource "islet_vpc" "demo" {
  name = var.vpc_name
}

resource "islet_firewall_rule" "intra_vpc" {
  vpc      = islet_vpc.demo.name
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

resource "islet_firewall_rule" "egress_https" {
  count = var.allow_public_egress ? 1 : 0

  vpc      = islet_vpc.demo.name
  name     = "allow-public-https"
  priority = 200
  action   = "allow"
  protocol = "tcp"
  ports    = ["443"]

  source = {
    self = true
  }

  destination = {
    public = true
  }
}

resource "islet_sandbox" "app" {
  slug      = var.sandbox_slug
  vpc       = islet_vpc.demo.name
  oci_image = var.oci_image
  cmd       = ["sh", "-c", "sleep infinity"]
  vcpu      = var.vcpu
  ram_mb    = var.ram_mb
  disk_mb   = var.disk_mb
  tags      = ["demo", "app"]

  depends_on = [islet_firewall_rule.intra_vpc]
}

resource "islet_sandbox_file" "greeting" {
  sandbox = islet_sandbox.app.slug
  path    = "/tmp/greeting.txt"
  content = "hello from islet\n"
  mode    = "0644"
}

resource "islet_exec" "ready" {
  sandbox               = islet_sandbox.app.slug
  cmd                   = ["sh", "-c", "cat /tmp/greeting.txt"]
  retry_until_exit_zero = true
  retry_timeout         = "1m"
  retry_interval        = "2s"

  triggers = {
    greeting_sha256 = islet_sandbox_file.greeting.content_sha256
  }
}

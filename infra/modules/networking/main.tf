variable "project_id" {
  type = string
}

variable "region" {
  type = string
}

variable "base_prefix" {
  type = string
}

variable "enable_connector" {
  type        = bool
  default     = true
  description = "Serverless VPC Access connector for the API and the jobs (use_private_vpc). False when the VPC exists only for the gateway database, whose gateways use Direct VPC egress instead."
}

resource "google_compute_network" "vpc" {
  name                    = "${var.base_prefix}-vpc"
  project                 = var.project_id
  auto_create_subnetworks = false
}

variable "enable_gateway_subnet" {
  type        = bool
  default     = false
  description = "Dedicated subnet for the hosted gateways' Direct VPC egress, kept apart from the API's subnet (and the Valkey PSC endpoint on it)."
}

variable "gateway_subnet_cidr" {
  type        = string
  default     = "10.0.1.0/24"
  description = "Range of the gateway subnet. Direct VPC egress takes addresses in blocks per instance, so leave headroom above max_instances."
}

resource "google_compute_subnetwork" "subnet" {
  name          = "${var.base_prefix}-subnet"
  project       = var.project_id
  region        = var.region
  network       = google_compute_network.vpc.id
  ip_cidr_range = "10.0.0.0/24"
}

resource "google_compute_subnetwork" "gateways" {
  count = var.enable_gateway_subnet ? 1 : 0

  name                     = "${var.base_prefix}-gateways"
  project                  = var.project_id
  region                   = var.region
  network                  = google_compute_network.vpc.id
  ip_cidr_range            = var.gateway_subnet_cidr
  private_ip_google_access = false
}

resource "google_compute_global_address" "private_ip" {
  name          = "${var.base_prefix}-private-ip"
  project       = var.project_id
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.vpc.id

  # The /16 is picked from free space at creation; create it after the
  # subnets so it can't race them for an overlapping range.
  depends_on = [
    google_compute_subnetwork.subnet,
    google_compute_subnetwork.gateways,
  ]
}

resource "google_service_networking_connection" "private_vpc" {
  network                 = google_compute_network.vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_ip.name]
}

resource "google_vpc_access_connector" "connector" {
  count = var.enable_connector ? 1 : 0

  name          = "${var.base_prefix}-vpc-conn"
  project       = var.project_id
  region        = var.region
  ip_cidr_range = "10.8.0.0/28"
  network       = google_compute_network.vpc.name

  min_instances = 2
  max_instances = 3
}

output "vpc_id" {
  value = google_compute_network.vpc.id
}

output "vpc_name" {
  value = google_compute_network.vpc.name
}

output "subnet_id" {
  value = google_compute_subnetwork.subnet.id
}

moved {
  from = google_vpc_access_connector.connector
  to   = google_vpc_access_connector.connector[0]
}

output "gateway_subnet_id" {
  value = try(google_compute_subnetwork.gateways[0].id, "")
}

output "vpc_connector_id" {
  value = try(google_vpc_access_connector.connector[0].id, "")
}

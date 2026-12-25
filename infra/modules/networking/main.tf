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

resource "google_compute_subnetwork" "subnet" {
  name          = "${var.base_prefix}-subnet"
  project       = var.project_id
  region        = var.region
  network       = google_compute_network.vpc.id
  ip_cidr_range = "10.0.0.0/24"
}

resource "google_compute_global_address" "private_ip" {
  name          = "${var.base_prefix}-private-ip"
  project       = var.project_id
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.vpc.id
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

output "vpc_connector_id" {
  value = try(google_vpc_access_connector.connector[0].id, "")
}

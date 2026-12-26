output "env" {
  description = "Resolved environment name"
  value       = local.env
}

output "base_prefix" {
  description = "Resource naming prefix"
  value       = local.base_prefix
}

output "cloud_run_url" {
  description = "Cloud Run service URL"
  value       = module.cloud_run.service_url
}

output "cloud_sql_connection_name" {
  description = "Cloud SQL instance connection name"
  value       = module.cloud_sql.connection_name
}

output "artifact_registry_url" {
  description = "Artifact Registry repository URL"
  value       = module.artifact_registry.repository_url
}

output "cloud_run_service_account" {
  description = "The API's service account email (the other workloads have their own; see modules/iam)"
  value       = module.iam.cloud_run_sa_email
}

output "cloud_build_service_account" {
  description = "Cloud Build service account email"
  value       = module.iam.cloud_build_sa_email
}

output "overfwd_url" {
  description = "Cloud Run URL of the shared Mailbox Gateway (if enabled). Useful for smoke-testing /openapi.json before the custom domain resolves."
  value       = var.enable_overfwd ? module.cloud_run_overfwd[0].service_url : ""
}

output "valkey_host" {
  description = "Valkey host (if enabled)"
  value       = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].host : ""
}

output "valkey_port" {
  description = "Valkey port (if enabled)"
  value       = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].port : ""
}

output "api_lb_ip" {
  description = "API LB IPv4 address (A record for `api_host_suffix` and `*.<suffix>`). Empty without enable_api_lb."
  value       = var.enable_api_lb ? module.api_lb[0].lb_ip : ""
}

output "api_lb_ipv6" {
  description = "API LB IPv6 address (AAAA record for `api_host_suffix` and `*.<suffix>`). Empty unless enable_api_lb and api_lb_enable_ipv6."
  value       = var.enable_api_lb ? module.api_lb[0].lb_ipv6 : ""
}

output "image_scan_workload_identity_provider" {
  description = "WIF provider .github/workflows/image-scan.yml signs in through."
  value       = module.image_scanning.workload_identity_provider
}

output "image_scan_service_account" {
  description = "Read-only service account of the scheduled image check."
  value       = module.image_scanning.service_account_email
}

output "gateway_vm_ip" {
  description = "Static IP of the gateway VM: the A record of every gateway domain placed on it (vm_proxy, vm). Empty when the VM is off."
  value       = local.gateway_vm_enabled ? module.gateway_vm[0].ip : ""
}

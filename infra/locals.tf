locals {
  env         = coalesce(var.env, terraform.workspace)
  base_prefix = "overslash-${local.env}"

  # Gateways switched on. Everything per-gateway (service, identity, key, API
  # wiring) is keyed on this, so `enabled = false` takes the gateway off
  # without dropping its config.
  hosted_mcp_gateways = { for k, g in var.hosted_mcp_gateways : k => g if g.enabled }

  # Gateways with a database on the shared gateway instance, on or off: the
  # data outlives the service.
  gateway_db_keys = toset([for k, g in var.hosted_mcp_gateways : k if g.database])
}

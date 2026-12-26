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

  gateway_db_enabled = length(local.gateway_db_keys) > 0

  # The gateway database is private-IP only, so it brings the VPC with it even
  # where the API runs without one (dev).
  vpc_enabled = var.use_private_vpc || local.gateway_db_enabled

  # Unset follows the networking mode: public in Auth Proxy mode, none in
  # private VPC mode.
  cloud_sql_public_ip = var.cloud_sql_public_ip != null ? var.cloud_sql_public_ip : !var.use_private_vpc
}

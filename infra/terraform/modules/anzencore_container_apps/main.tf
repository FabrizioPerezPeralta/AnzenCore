locals {
  common_tags = {
    project      = var.project_name
    environment  = var.environment
    managed_by   = "terraform-opentofu"
    cost_center  = "CC-FINTECH-SEC-06"
    finops_scope = "anzencore-bi-cloud"
    ods_aligned  = "ODS-8-9-16"
  }

  # Estimación paramétrica FinOps / Infracost mensual en USD según ambiente (Azure East US)
  is_prod = var.environment == "prod"
  cost_breakdown_usd = {
    azurerm_container_app_dashboard     = local.is_prod ? 12.40 : 4.20
    azurerm_container_app_api           = local.is_prod ? 10.80 : 3.60
    azurerm_container_registry_main     = 5.00 # Basic SKU (~$0.167/day)
    azurerm_log_analytics_workspace     = local.is_prod ? 5.52 : 1.38 # $2.76/GB PerGB2018
    azurerm_storage_account_docs        = local.is_prod ? 1.13 : 0.45 # Standard LRS Static Web
    azurerm_container_app_environment   = 0.00 # Consumption plan base
    azurerm_resource_group_main         = 0.00 # Sin costo base
  }
  total_azure_monthly_usd = (
    local.cost_breakdown_usd.azurerm_container_app_dashboard +
    local.cost_breakdown_usd.azurerm_container_app_api +
    local.cost_breakdown_usd.azurerm_container_registry_main +
    local.cost_breakdown_usd.azurerm_log_analytics_workspace +
    local.cost_breakdown_usd.azurerm_storage_account_docs
  )
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${var.project_name}-${var.environment}"
  location = var.location
  tags     = local.common_tags
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-${var.project_name}-${var.environment}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = local.common_tags
}

resource "random_string" "acr_suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_container_registry" "main" {
  name                = replace("acr${var.project_name}${var.environment}${random_string.acr_suffix.result}", "-", "")
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  sku                 = "Basic"
  admin_enabled       = true
  tags                = local.common_tags
}

resource "azurerm_container_app_environment" "main" {
  name                       = "cae-${var.project_name}-${var.environment}"
  location                   = azurerm_resource_group.main.location
  resource_group_name        = azurerm_resource_group.main.name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  tags                       = local.common_tags
}

resource "azurerm_container_app" "dashboard" {
  name                         = "ca-${var.project_name}-dashboard-${var.environment}"
  container_app_environment_id = azurerm_container_app_environment.main.id
  resource_group_name          = azurerm_resource_group.main.name
  revision_mode                = "Single"
  tags                         = local.common_tags

  secret {
    name  = "acr-password"
    value = azurerm_container_registry.main.admin_password
  }

  secret {
    name  = "supabase-url"
    value = var.supabase_url
  }

  secret {
    name  = "supabase-key"
    value = var.supabase_key
  }

  secret {
    name  = "supabase-service-role-key"
    value = var.supabase_service_role_key
  }

  registry {
    server               = azurerm_container_registry.main.login_server
    username             = azurerm_container_registry.main.admin_username
    password_secret_name = "acr-password"
  }

  ingress {
    external_enabled = true
    target_port      = 8501

    traffic_weight {
      percentage      = 100
      latest_revision = true
    }
  }

  template {
    min_replicas = 1
    max_replicas = 2

    container {
      name   = "dashboard"
      image  = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest" # Dummy image
      cpu    = 0.5
      memory = "1Gi"

      env {
        name        = "SUPABASE_URL"
        secret_name = "supabase-url"
      }

      env {
        name        = "SUPABASE_KEY"
        secret_name = "supabase-key"
      }

      env {
        name        = "SUPABASE_SERVICE_ROLE_KEY"
        secret_name = "supabase-service-role-key"
      }

      env {
        name  = "DATALAKE_STORAGE_ACCOUNT"
        value = azurerm_storage_account.datalake.name
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].container[0].image,
      registry
    ]
  }
}

resource "azurerm_container_app" "api" {
  name                         = "ca-${var.project_name}-api-${var.environment}"
  container_app_environment_id = azurerm_container_app_environment.main.id
  resource_group_name          = azurerm_resource_group.main.name
  revision_mode                = "Single"
  tags                         = local.common_tags

  secret {
    name  = "acr-password"
    value = azurerm_container_registry.main.admin_password
  }

  secret {
    name  = "supabase-url"
    value = var.supabase_url
  }

  secret {
    name  = "supabase-key"
    value = var.supabase_key
  }

  secret {
    name  = "supabase-service-role-key"
    value = var.supabase_service_role_key
  }

  registry {
    server               = azurerm_container_registry.main.login_server
    username             = azurerm_container_registry.main.admin_username
    password_secret_name = "acr-password"
  }

  ingress {
    external_enabled = true
    target_port      = 8000

    traffic_weight {
      percentage      = 100
      latest_revision = true
    }
  }

  template {
    min_replicas = 1
    max_replicas = 2

    container {
      name   = "api"
      image  = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest" # Dummy image
      cpu    = 0.5
      memory = "1Gi"

      env {
        name        = "SUPABASE_URL"
        secret_name = "supabase-url"
      }

      env {
        name        = "SUPABASE_KEY"
        secret_name = "supabase-key"
      }

      env {
        name        = "SUPABASE_SERVICE_ROLE_KEY"
        secret_name = "supabase-service-role-key"
      }

      env {
        name  = "DATALAKE_STORAGE_ACCOUNT"
        value = azurerm_storage_account.datalake.name
      }
    }
  }
  lifecycle {
    ignore_changes = [
      template[0].container[0].image,
      registry
    ]
  }
}

resource "random_string" "storage_suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_storage_account" "docs" {
  name                     = replace("stdocs${var.environment}${random_string.storage_suffix.result}", "-", "")
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  tags                     = local.common_tags

  static_website {
    index_document     = "index.html"
    error_404_document = "404.html"
  }
}

# ============================================================================
# DATA LAKEHOUSE MEDALLION (ADLS Gen2 + Bronze / Silver / Gold)
# ============================================================================

resource "azurerm_storage_account" "datalake" {
  name                     = substr(replace("adls${var.project_name}${var.environment}${random_string.storage_suffix.result}", "-", ""), 0, 24)
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  account_kind             = "StorageV2"
  is_hns_enabled           = true

  tags = merge(local.common_tags, {
    layer = "DataLakehouse"
  })
}

resource "azurerm_storage_data_lake_gen2_filesystem" "bronze" {
  name               = "bronze"
  storage_account_id = azurerm_storage_account.datalake.id
}

resource "azurerm_storage_data_lake_gen2_filesystem" "silver" {
  name               = "silver"
  storage_account_id = azurerm_storage_account.datalake.id
}

resource "azurerm_storage_data_lake_gen2_filesystem" "gold" {
  name               = "gold"
  storage_account_id = azurerm_storage_account.datalake.id
}

# ============================================================================
# AZURE DATA FACTORY (ORQUESTACIÓN ETL/ELT)
# ============================================================================

resource "azurerm_data_factory" "main" {
  name                = "adf-${var.project_name}-${var.environment}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name

  identity {
    type = "SystemAssigned"
  }

  tags = local.common_tags
}

# NOTA: La asignacion de roles RBAC (Microsoft.Authorization/roleAssignments/write)
# requiere rol de 'Owner' o 'User Access Administrator' en la suscripcion de Azure.
# Si el Service Principal en GitHub Actions solo tiene rol de 'Contributor', se asigna
# manualmente en Azure Portal o mediante claves de acceso para evitar el error 403.
#
# resource "azurerm_role_assignment" "adf_datalake_role" {
#   scope                = azurerm_storage_account.datalake.id
#   role_definition_name = "Storage Blob Data Contributor"
#   principal_id         = azurerm_data_factory.main.identity[0].principal_id
# }

# ============================================================================
# AZURE EVENT GRID (DISPARADORES AUTOMÁTICOS POR EVENTO)
# ============================================================================

resource "azurerm_eventgrid_system_topic" "storage_events" {
  name                   = "evgt-${var.project_name}-storage-${var.environment}"
  resource_group_name    = azurerm_resource_group.main.name
  location               = azurerm_resource_group.main.location
  source_arm_resource_id = azurerm_storage_account.datalake.id
  topic_type             = "Microsoft.Storage.StorageAccounts"

  tags = local.common_tags
}

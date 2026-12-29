terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.116"
    }
  }

  backend "azurerm" {
    resource_group_name  = "rg-terraform-state"
    storage_account_name = "tfstateanzencore"
    container_name       = "tfstate"
    key                  = "anzencore-prod.tfstate"
  }
}

provider "azurerm" {
  features {
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}

module "anzencore" {
  source = "../../modules/anzencore_container_apps"

  project_name    = var.project_name
  environment     = var.environment
  location        = var.location
  supabase_url    = var.supabase_url
  supabase_key    = var.supabase_key
  supabase_service_role_key = var.supabase_service_role_key
  dashboard_image = var.dashboard_image
  api_image       = var.api_image
}

# Segundo comentario para forzar ejecución del workflow de Terraform después de arreglar variables

import {
  to = module.anzencore.azurerm_resource_group.main
  id = "/subscriptions/de728010-9548-4792-96c1-5206957e6031/resourceGroups/rg-anzencore-prod"
}

import {
  to = module.anzencore.azurerm_container_app.dashboard
  id = "/subscriptions/de728010-9548-4792-96c1-5206957e6031/resourceGroups/rg-anzencore-prod/providers/Microsoft.App/containerApps/ca-anzencore-dashboard-prod"
}

import {
  to = module.anzencore.azurerm_container_app.api
  id = "/subscriptions/de728010-9548-4792-96c1-5206957e6031/resourceGroups/rg-anzencore-prod/providers/Microsoft.App/containerApps/ca-anzencore-api-prod"
}

output "resource_group_name" {
  description = "Nombre del Resource Group aprovisionado en Azure."
  value       = azurerm_resource_group.main.name
}

output "container_registry_login_server" {
  description = "Servidor de login del Azure Container Registry (ACR)."
  value       = azurerm_container_registry.main.login_server
}

output "dashboard_url" {
  description = "FQDN público del contenedor Dashboard BI (Streamlit)."
  value       = azurerm_container_app.dashboard.latest_revision_fqdn
}

output "api_url" {
  description = "FQDN público del contenedor API Backend (FastAPI)."
  value       = azurerm_container_app.api.latest_revision_fqdn
}

output "docs_url" {
  description = "Endpoint web estático de la documentación en Azure Storage."
  value       = azurerm_storage_account.docs.primary_web_endpoint
}

output "docs_storage_account_name" {
  description = "Nombre del Storage Account para documentación."
  value       = azurerm_storage_account.docs.name
}

output "datalake_storage_account_name" {
  description = "Nombre del Storage Account ADLS Gen2 para el Data Lakehouse Medallón."
  value       = azurerm_storage_account.datalake.name
}

output "datalake_storage_account_id" {
  description = "ID del recurso Storage Account ADLS Gen2."
  value       = azurerm_storage_account.datalake.id
}

output "datalake_dfs_endpoint" {
  description = "Endpoint DFS jerárquico del Data Lake Storage Gen2."
  value       = azurerm_storage_account.datalake.primary_dfs_endpoint
}

output "datalake_blob_endpoint" {
  description = "Endpoint Blob primario del Data Lake Storage Gen2."
  value       = azurerm_storage_account.datalake.primary_blob_endpoint
}

output "data_factory_name" {
  description = "Nombre de la instancia de Azure Data Factory para orquestación ETL."
  value       = azurerm_data_factory.main.name
}

output "data_factory_id" {
  description = "ID del recurso Azure Data Factory."
  value       = azurerm_data_factory.main.id
}

output "eventgrid_system_topic_name" {
  description = "Nombre del Event Grid System Topic para eventos BlobCreated."
  value       = azurerm_eventgrid_system_topic.storage_events.name
}

output "estimated_monthly_cost_usd" {
  description = "Costo mensual estimado de la infraestructura Azure (USD) según FinOps / Infracost."
  value       = local.total_azure_monthly_usd
}

output "finops_cost_breakdown_usd" {
  description = "Desglose mensual estimado por recurso de Terraform/OpenTofu en USD."
  value       = local.cost_breakdown_usd
}

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.6.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | ~> 3.116 |

## Providers

No providers.

## Modules

| Name | Source | Version |
|------|--------|---------|
| <a name="module_anzencore"></a> [anzencore](#module\_anzencore) | ../../modules/anzencore_container_apps | n/a |

## Resources

No resources.

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_api_image"></a> [api\_image](#input\_api\_image) | Docker image for the API. | `string` | `"mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"` | no |
| <a name="input_dashboard_image"></a> [dashboard\_image](#input\_dashboard\_image) | Docker image for the dashboard. | `string` | `"mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"` | no |
| <a name="input_environment"></a> [environment](#input\_environment) | Ambiente de despliegue (ej. prod, dev). | `string` | `"prod"` | no |
| <a name="input_location"></a> [location](#input\_location) | Region de Azure para el despliegue. | `string` | `"eastus"` | no |
| <a name="input_project_name"></a> [project\_name](#input\_project\_name) | Nombre base del proyecto. | `string` | `"anzencore"` | no |
| <a name="input_supabase_key"></a> [supabase\_key](#input\_supabase\_key) | Anon key de Supabase. | `string` | n/a | yes |
| <a name="input_supabase_service_role_key"></a> [supabase\_service\_role\_key](#input\_supabase\_service\_role\_key) | Service Role Key de Supabase. | `string` | n/a | yes |
| <a name="input_supabase_url"></a> [supabase\_url](#input\_supabase\_url) | URL del proyecto Supabase. | `string` | n/a | yes |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_api_url"></a> [api\_url](#output\_api\_url) | n/a |
| <a name="output_container_registry_login_server"></a> [container\_registry\_login\_server](#output\_container\_registry\_login\_server) | n/a |
| <a name="output_dashboard_url"></a> [dashboard\_url](#output\_dashboard\_url) | n/a |
| <a name="output_data_factory_name"></a> [data\_factory\_name](#output\_data\_factory\_name) | n/a |
| <a name="output_datalake_dfs_endpoint"></a> [datalake\_dfs\_endpoint](#output\_datalake\_dfs\_endpoint) | n/a |
| <a name="output_datalake_storage_account_name"></a> [datalake\_storage\_account\_name](#output\_datalake\_storage\_account\_name) | n/a |
| <a name="output_docs_storage_account_name"></a> [docs\_storage\_account\_name](#output\_docs\_storage\_account\_name) | n/a |
| <a name="output_docs_url"></a> [docs\_url](#output\_docs\_url) | n/a |
| <a name="output_estimated_monthly_cost_usd"></a> [estimated\_monthly\_cost\_usd](#output\_estimated\_monthly\_cost\_usd) | n/a |
| <a name="output_eventgrid_system_topic_name"></a> [eventgrid\_system\_topic\_name](#output\_eventgrid\_system\_topic\_name) | n/a |
| <a name="output_finops_cost_breakdown_usd"></a> [finops\_cost\_breakdown\_usd](#output\_finops\_cost\_breakdown\_usd) | n/a |
| <a name="output_resource_group_name"></a> [resource\_group\_name](#output\_resource\_group\_name) | n/a |
<!-- END_TF_DOCS -->
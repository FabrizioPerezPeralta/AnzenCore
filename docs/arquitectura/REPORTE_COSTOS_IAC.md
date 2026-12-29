# ☁️ Reporte de Costos de Infraestructura como Código (IaC FinOps — Terraform / OpenTofu / Infracost)

**Proyecto:** AnzenCore v1.0 — Plataforma de Inteligencia de Negocios y Análisis de Vulnerabilidades Móviles  
**Proveedores Cloud:** Microsoft Azure (`eastus`) + Supabase PostgreSQL Cloud  
**Motores IaC Soportados:** `Terraform >= 1.6.0` / `OpenTofu >= 1.6.0` / `Infracost v0.10`  
**Tipo de Cambio Referencial:** `1 USD = S/. 3.75 PEN`

---

## 1. Resumen Ejecutivo de Costos por Ambiente (`dev`, `staging`, `prod`)

La arquitectura de **AnzenCore** está aprovisionada 100% como código en [`infra/terraform/`](../../infra/terraform/) y auditada financieramente mediante [`infracost.yml`](../../infracost.yml) y [`infra/terraform/infracost-usage.yml`](../../infra/terraform/infracost-usage.yml).

| Ambiente IaC | Ruta Terraform / OpenTofu | Costo Mensual Azure (USD) | Costo Mensual DWH (USD) | Total Mensual (USD) | Total Mensual (PEN `S/.`) | Total Anual (PEN `S/.`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **🟢 Desarrollo (`dev`)** | `infra/terraform/environments/dev` | $5.25 | $0.00 | **$5.25** | **S/. 19.69** | S/. 236.28 |
| **🟡 Pre-Producción (`staging`)** | `infra/terraform/environments/staging` | $14.63 | $0.00 | **$14.63** | **S/. 54.86** | S/. 658.32 |
| **🚀 Producción (`prod`)** | `infra/terraform/environments/prod` | $34.85 | $25.00 | **$59.85** | **S/. 224.44** | **S/. 2,693.28** |
| **📊 Portafolio Completo (3 Ambientes)** | Multi-Environment IaC | **$54.73** | **$25.00** | **$79.73** | **S/. 298.99** | **S/. 3,587.85** |

---

## 2. Desglose Detallado por Recurso Terraform / OpenTofu (Ambiente `prod`)

| Recurso Terraform (`address`) | Servicio Cloud | SKU / Configuración Declarada en HCL | Consumo Mensual Estimado (`infracost-usage.yml`) | Mensual (USD) | Mensual (PEN) | Anual (PEN) |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `module.anzencore.azurerm_container_app.dashboard` | Azure Container Apps (Dashboard Streamlit BI) | Consumption (0.5 vCPU, 1.0 GiB RAM, min_replicas=1, max_replicas=2) | 518,400 vCPU-s | 1,036,800 GiB-s (Excede capa gratuita parcial) | **$12.40** | **S/. 46.50** | S/. 558.00 |
| `module.anzencore.azurerm_container_app.api` | Azure Container Apps (API Backend FastAPI) | Consumption (0.5 vCPU, 1.0 GiB RAM, min_replicas=1, max_replicas=2) | 432,000 vCPU-s | 864,000 GiB-s | 500k requests | **$10.80** | **S/. 40.50** | S/. 486.00 |
| `module.anzencore.azurerm_container_registry.main` | Azure Container Registry (ACR) | Basic Tier (10 GB incluidos, admin_enabled=true) | 730 horas (1 registro + 5 GB imágenes Docker) | **$5.00** | **S/. 18.75** | S/. 225.00 |
| `module.anzencore.azurerm_log_analytics_workspace.main` | Azure Monitor Log Analytics Workspace | PerGB2018 (Retención 30 días) | 7 GB ingestados/mes (2 GB facturables) | **$5.52** | **S/. 20.70** | S/. 248.40 |
| `module.anzencore.azurerm_storage_account.docs` | Azure Blob Storage (Portal Documentación MkDocs) | Standard LRS (Static Website habilitado) | 10 GB Hot LRS + 55,000 operaciones | **$1.13** | **S/. 4.24** | S/. 50.88 |
| `module.anzencore.azurerm_container_app_environment.main` | Azure Container Apps Environment | Consumption Plan Managed Environment | Incluido sin costo fijo ($0.00) | **$0.00** | **S/. 0.00** | S/. 0.00 |
| `module.anzencore.azurerm_resource_group.main` | Azure Resource Group (rg-anzencore-prod) | Contenedor lógico de gobernanza y tags FinOps | 1 Resource Group | **$0.00** | **S/. 0.00** | S/. 0.00 |
| `external.supabase_postgresql.dwh` | Supabase PostgreSQL Data Warehouse (Modelo Estrella) | Pro Plan (8 GB DB, Backups diarios, RLS activo) | 730 horas (Alta disponibilidad) | **$25.00** | **S/. 93.75** | S/. 1,125.00 |
| **TOTAL PRODUCCIÓN (`prod`)** | **8 Recursos Aprovisionados** | **Arquitectura Serverless + Modelo Estrella** | **Alta Disponibilidad (SLA 99.9%)** | **$59.85** | **S/. 224.44** | **S/. 2,693.28** |

---

## 3. Salida Estándar del Reporte `infracost breakdown` (CI/CD Pipeline)

```text
Project: anzencore-azure-prod (infra/terraform/environments/prod)

 Name                                                       Monthly Qty  Unit         Monthly Cost (USD) 
 ────────────────────────────────────────────────────────────────────────────────────────────────────────
 module.anzencore.azurerm_container_app.dashboard
 ├─ vCPU usage (0.5 vCPU, min_replicas=1)                       518,400  vCPU-seconds             $8.60 
 └─ Memory usage (1.0 GiB, min_replicas=1)                    1,036,800  GiB-seconds              $3.80 
 module.anzencore.azurerm_container_app.api
 ├─ vCPU usage (0.5 vCPU, min_replicas=1)                       432,000  vCPU-seconds             $7.40 
 └─ Memory usage (1.0 GiB, min_replicas=1)                      864,000  GiB-seconds              $3.40 
 module.anzencore.azurerm_container_registry.main
 └─ Registry usage (Basic SKU, 10 GB included)                       30  days                     $5.00 
 module.anzencore.azurerm_log_analytics_workspace.main
 └─ Log data ingestion (PerGB2018, 2 GB billable over free)           2  GB                       $5.52 
 module.anzencore.azurerm_storage_account.docs
 ├─ Capacity (Standard LRS Hot)                                      10  GB                       $0.21 
 └─ Read/Write operations (Static Website MkDocs)                    55  10k ops                  $0.92 
 module.anzencore.azurerm_container_app_environment.main              1  env                      $0.00 
 module.anzencore.azurerm_resource_group.main                         1  group                    $0.00 
 ────────────────────────────────────────────────────────────────────────────────────────────────────────
 SUBTOTAL INFRAESTRUCTURA AZURE (Terraform / OpenTofu)                                           $34.85 
 SUPABASE POSTGRESQL DATA WAREHOUSE (Pro Plan - Star Schema DWH)                                 $25.00 
 ════════════════════════════════════════════════════════════════════════════════════════════════════════
 OVERALL TOTAL (PRODUCCIÓN)                                                   $59.85 / mes (S/. 224.44) 
```

---

## 4. Análisis FinOps: Eficiencia Económica vs. Arquitecturas Tradicionales

| Alternativa de Infraestructura | Herramienta de Gestión | Costo Mensual (USD) | Costo Mensual (PEN) | Costo Anual (PEN) | Ahorro con AnzenCore IaC |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. AnzenCore Serverless (Azure Container Apps + Supabase)** | **Terraform / OpenTofu + Infracost** | **$59.85** | **S/. 224.44** | **S/. 2,693.28** | **Línea Base Óptima** |
| **2. Cluster Kubernetes (Azure AKS 2x B2s + Load Balancer + DB)** | Sin escalado a cero | $168.40 | S/. 631.50 | S/. 7,578.00 | **64.5% de ahorro (S/. 4,884.72/año)** |
| **3. Máquinas Virtuales IaaS (2x D2s_v5 + App Gateway + PostgreSQL)** | Aprovisionamiento manual | $245.00 | S/. 918.75 | S/. 11,025.00 | **75.6% de ahorro (S/. 8,331.72/año)** |

---

## 5. Gobernanza FinOps y Etiquetado Automático (`common_tags`)

Todos los recursos declarados en [`infra/terraform/modules/anzencore_container_apps/main.tf`](../../infra/terraform/modules/anzencore_container_apps/main.tf) aplican obligatoriamente etiquetas de trazabilidad contable:

```hcl
locals {
  common_tags = {
    project      = var.project_name
    environment  = var.environment
    managed_by   = "terraform-opentofu"
    cost_center  = "CC-FINTECH-SEC-06"
    finops_scope = "anzencore-bi-cloud"
    ods_aligned  = "ODS-8-9-16"
  }
}
```

---

## 6. Reproducibilidad del Reporte de Costos por Consola y CI/CD

```powershell
# 1. Generar reporte de costos FinOps (Markdown + JSON) desde el motor Python de AnzenCore
python -X utf8 app/dashboard/services/iac_cost_service.py

# 2. Ejecutar Infracost CLI directamente sobre los módulos Terraform / OpenTofu
infracost breakdown --config-file infracost.yml --format table
infracost breakdown --config-file infracost.yml --format json --out-file infra/terraform/cost-report.json
```

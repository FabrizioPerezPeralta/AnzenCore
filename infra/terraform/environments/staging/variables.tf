variable "project_name" {
  type        = string
  description = "Nombre base del proyecto."
  default     = "anzencore"
}

variable "environment" {
  type        = string
  description = "Ambiente de despliegue (staging)."
  default     = "staging"
}

variable "location" {
  type        = string
  description = "Region de Azure para el despliegue."
  default     = "eastus"
}

variable "supabase_url" {
  type        = string
  sensitive   = true
  description = "URL del proyecto Supabase."
  default     = "https://example.supabase.co"
}

variable "supabase_key" {
  type        = string
  sensitive   = true
  description = "Anon key de Supabase."
  default     = "placeholder"
}

variable "supabase_service_role_key" {
  type        = string
  sensitive   = true
  description = "Service Role Key de Supabase."
  default     = "placeholder"
}

variable "dashboard_image" {
  type        = string
  description = "Docker image for the dashboard."
  default     = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"
}

variable "api_image" {
  type        = string
  description = "Docker image for the API."
  default     = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"
}

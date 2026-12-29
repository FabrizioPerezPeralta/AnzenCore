import os

from app.common.constants import DEFAULT_ANZEN_EXTERNAL_URL


class ApiSettings:
    app_name = "AnzenCore API"
    api_prefix = "/api/v1"
    supabase_url = os.getenv("SUPABASE_URL", "")
    supabase_key = os.getenv("SUPABASE_KEY", "")
    supabase_service_role_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
    qdrant_path = os.getenv("QDRANT_PATH", "data/qdrant_local")
    qdrant_url = os.getenv("QDRANT_URL", "")
    qdrant_collection = os.getenv("QDRANT_COLLECTION", "anzencore_rag_docs")
    cors_origins = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "*").split(",")
        if origin.strip()
    ]
    anzen_external_url = DEFAULT_ANZEN_EXTERNAL_URL

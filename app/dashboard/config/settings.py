import os

import streamlit as st

from app.common.constants import DEFAULT_ANZEN_EXTERNAL_URL


class DashboardSettings:
    page_title = "AnzenCore"
    page_icon = "shield"
    layout = "wide"
    apk_path = "assets/AnzenCore_Agent.apk"
    apk_filename = "AnzenCore.apk"
    # Intervalo de ping/online-users en segundos (st.fragment run_every)
    # No causa parpadeo de página completa — solo refresca el bloque del monitor.
    ping_interval_s = 30
    # URL del servicio externo de analisis de calidad (anestatico)
    anzen_external_url = DEFAULT_ANZEN_EXTERNAL_URL


def _get_secret(key):
    val = os.getenv(key)
    if val:
        return val
    try:
        return st.secrets.get(key, "")
    except Exception:
        return ""

def get_supabase_settings():
    return {
        "url": _get_secret("SUPABASE_URL"),
        "key": _get_secret("SUPABASE_KEY"),
        "service_role_key": _get_secret("SUPABASE_SERVICE_ROLE_KEY"),
    }


def get_qdrant_settings():
    return {
        "local_path": _get_secret("QDRANT_PATH") or "data/qdrant_local",
        "url": _get_secret("QDRANT_URL"),
        "collection": _get_secret("QDRANT_COLLECTION") or "anzencore_rag_docs",
        "auto_sync": (_get_secret("QDRANT_AUTO_SYNC") or "true").lower() in ("1", "true", "yes"),
    }

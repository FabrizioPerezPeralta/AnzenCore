import time

import streamlit as st

from app.dashboard.config.settings import DashboardSettings
from app.dashboard.config.styles import inject_css
from app.dashboard.controllers.dashboard_controller import DashboardController
from app.dashboard.models.supabase_model import SupabaseModel
from app.dashboard.views.dashboard_view import NAV_ITEMS, DashboardView

_VALID_SECTIONS = {item["key"] for item in NAV_ITEMS}
_USER_DATA_TTL_SECONDS = 30.0


st.set_page_config(
    page_title=DashboardSettings.page_title,
    page_icon="🛡️",
    layout=DashboardSettings.layout,
)


def _sync_nav_with_query_params() -> None:
    """Restaura `nav_section` desde `?section=...` al recargar la página (si es válido)."""
    try:
        qp = st.query_params
        section_qp = qp.get("section") if hasattr(qp, "get") else None
        if isinstance(section_qp, list):
            section_qp = section_qp[0] if section_qp else None
        if isinstance(section_qp, str) and section_qp in _VALID_SECTIONS:
            st.session_state.nav_section = section_qp
    except Exception:
        pass


def _update_query_param_section(section: str) -> None:
    """Refleja la sección activa en `?section=...` sin romper mocks en pruebas."""
    try:
        if section in _VALID_SECTIONS and hasattr(st, "query_params"):
            st.query_params["section"] = section
    except Exception:
        pass


def _get_cached_user_data(controller, user_id, ttl: float = _USER_DATA_TTL_SECONDS):
    """
    Cachea `reports` y `apk_scans` por usuario en `session_state` durante `ttl` segundos
    para evitar consultar Supabase en cada clic dentro de BI, FinOps o RAG.
    """
    now = time.monotonic()
    invalidate = bool(st.session_state.get("_invalidate_data_cache", False))
    cache = st.session_state.get("_user_data_cache") if hasattr(st.session_state, "get") else None

    if (
        not invalidate
        and isinstance(cache, dict)
        and cache.get("user_id") == user_id
        and (now - float(cache.get("fetched_at", 0.0))) < ttl
    ):
        return cache["reports"], cache["apk_scans"]

    reports = controller.fetch_all_reports(user_id)
    apk_scans = controller.fetch_apk_scans(user_id)
    try:
        st.session_state._user_data_cache = {
            "user_id": user_id,
            "fetched_at": now,
            "reports": reports,
            "apk_scans": apk_scans,
        }
        st.session_state._invalidate_data_cache = False
    except Exception:
        pass
    return reports, apk_scans


def bootstrap():
    if "model" not in st.session_state:
        st.session_state.model = SupabaseModel()
        st.session_state.controller = DashboardController(st.session_state.model)
        st.session_state.view = DashboardView()
    if "ui_theme" not in st.session_state:
        st.session_state.ui_theme = "dark"
    # Sección activa por defecto (restaurada desde URL si existe)
    if "nav_section" not in st.session_state:
        st.session_state.nav_section = "inicio"
    _sync_nav_with_query_params()


@st.fragment(run_every=DashboardSettings.ping_interval_s)
def _ping_fragment(controller):
    """
    Actualiza el ping y guarda usuarios online en session_state.
    Solo este bloque se refresca cada N segundos — sin parpadeo de página completa.
    La lista de usuarios se muestra en la página Comunidad, no en el sidebar.
    """
    user_id = st.session_state.user["id"]
    controller.update_user_ping(user_id)
    online_users = controller.fetch_online_list()
    st.session_state.online_users = online_users


def main():
    bootstrap()
    ui_theme = st.session_state.get("ui_theme", "dark") if hasattr(st.session_state, "get") else "dark"
    inject_css(ui_theme)
    controller = st.session_state.controller
    view = st.session_state.view

    # ── Pantalla de login ──────────────────────────────────────────────────
    if "user" not in st.session_state:
        username, password, login_button, new_username, new_password, signup_button = (
            view.render_login()
        )
        if login_button:
            user = controller.login(username, password)
            if user:
                st.session_state.user = user
                st.session_state._invalidate_data_cache = True
                st.rerun()
            else:
                st.error("Credenciales incorrectas.")

        if signup_button:
            ok, message = controller.signup(new_username, new_password)
            if ok:
                st.success(message)
            else:
                st.error(message)
        return

    # ── Dashboard ──────────────────────────────────────────────────────────
    user_id = st.session_state.user["id"]

    # Sidebar con nav — devuelve True si se presionó logout
    if view.render_sidebar(st.session_state.user):
        del st.session_state.user
        del st.session_state.nav_section
        if "_user_data_cache" in st.session_state:
            del st.session_state._user_data_cache
        try:
            if hasattr(st, "query_params") and "section" in st.query_params:
                del st.query_params["section"]
        except Exception:
            pass
        st.rerun()

    _update_query_param_section(st.session_state.get("nav_section", "inicio"))

    # Datos cacheados (TTL 30s) de la sesión activa
    reports, apk_scans = _get_cached_user_data(controller, user_id)

    # Contenido principal según sección seleccionada
    view.render_dashboard(
        st.session_state.user,
        reports,
        apk_scans,
        controller,
    )

    # Fragment aislado: actualiza ping y online_users sin rerender de página
    _ping_fragment(controller)


if __name__ == "__main__":
    main()

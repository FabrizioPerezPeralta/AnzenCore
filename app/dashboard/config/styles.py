"""
AnzenCore – CSS styles injected into Streamlit via st.markdown.
"""

GLOBAL_CSS = """
<style>
/* —— Google Font —— */
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap');

/* —— Root palette (Functional colors) —— */
:root {
    --cyan:    #0EA5E9;
    --green:   #10B981;
    --red:     #EF4444;
    --orange:  #F59E0B;
    --yellow:  #EAB308;
    --blue:    #2563EB;
}

/* —— Base Typography —— */
html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', sans-serif !important;
}

/* —— Hide default Streamlit chrome —— */
#MainMenu, footer { visibility: hidden; }
header { background: transparent !important; }
[data-testid="stHeader"]::before { content: none !important; }
.block-container { padding: 1.5rem 2rem 3rem !important; max-width: 1400px !important; }

/* —— Scrollbar —— */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: rgba(128,128,128,0.3); border-radius: 3px; }

/* —— Cards / glass panels —— */
div[data-testid="stVerticalBlock"] > div[data-testid="stVerticalBlockBorderWrapper"],
div[data-testid="stForm"] {
    background: linear-gradient(180deg, rgba(23, 32, 51, 0.85) 0%, rgba(17, 24, 39, 0.9) 100%) !important;
    border: 1px solid rgba(148, 163, 184, 0.18) !important;
    border-radius: 14px !important;
    box-shadow: 0 8px 24px -6px rgba(0, 0, 0, 0.35);
    padding: 1.05rem !important;
    transition: border-color 0.2s ease, box-shadow 0.2s ease;
}
div[data-testid="stVerticalBlock"] > div[data-testid="stVerticalBlockBorderWrapper"]:hover {
    border-color: rgba(56, 189, 248, 0.28) !important;
}

/* —— Page Header Breadcrumb —— */
.page-header {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    padding: 0.38rem 0.9rem;
    margin-bottom: 1.15rem;
    border-radius: 9999px;
    background: rgba(14, 165, 233, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.28);
    font-size: 0.84rem;
    font-weight: 600;
    color: #94A3B8;
    letter-spacing: 0.01em;
}
.page-header span {
    color: #38BDF8;
    font-weight: 700;
}

/* —— Posture & Enhanced Metrics Strip —— */
.posture-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 0.85rem;
    margin: 0.9rem 0 1.2rem 0;
}
.posture-card {
    background: linear-gradient(145deg, rgba(23, 32, 51, 0.92), rgba(15, 23, 42, 0.92));
    border: 1px solid rgba(56, 189, 248, 0.22);
    border-top: 3px solid #0EA5E9;
    border-radius: 12px;
    padding: 0.85rem 1rem;
    box-shadow: 0 6px 18px rgba(0, 0, 0, 0.22);
}
.posture-card.good { border-top-color: #10B981; }
.posture-card.warn { border-top-color: #F59E0B; }
.posture-card.crit { border-top-color: #EF4444; }
.posture-label {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #94A3B8;
    font-weight: 700;
}
.posture-value {
    font-size: 1.45rem;
    font-weight: 800;
    color: #F8FAFC;
    margin-top: 0.2rem;
    line-height: 1.2;
}
.posture-sub {
    font-size: 0.76rem;
    color: #94A3B8;
    margin-top: 0.25rem;
}

/* —— Metrics —— */
div[data-testid="stMetric"] {
    background: linear-gradient(160deg, rgba(23, 32, 51, 0.9), rgba(15, 23, 42, 0.95)) !important;
    border: 1px solid rgba(148, 163, 184, 0.18) !important;
    border-left: 3px solid var(--accent-color) !important;
    border-radius: 12px !important;
    padding: 1rem 1.2rem !important;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
    transition: transform 0.2s ease, border-color 0.2s ease;
}
div[data-testid="stMetric"]:hover {
    transform: translateY(-2px);
    border-color: rgba(56, 189, 248, 0.45) !important;
}
div[data-testid="stMetricValue"] {
    font-size: 1.75rem !important;
    font-weight: 800 !important;
    color: #38BDF8 !important;
}
div[data-testid="stMetricLabel"] {
    font-size: 0.76rem !important;
    font-weight: 700 !important;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #94A3B8 !important;
}

/* —— Headings —— */
h1 {
    font-size: 2rem !important;
    font-weight: 800 !important;
    margin-bottom: 0.5rem !important;
}
h2 {
    font-size: 1.25rem !important;
    font-weight: 700 !important;
}
h3 {
    font-size: 1.1rem !important;
    font-weight: 600 !important;
}

/* —— Buttons —— */
.stButton > button {
    border-radius: 8px !important;
    font-weight: 600 !important;
    transition: all 0.2s ease !important;
}
.stButton > button:hover {
    filter: brightness(1.1);
    transform: translateY(-1px);
}
.stButton > button[kind="primary"] {
    background-color: var(--accent-color) !important;
    color: #ffffff !important;
    border: none !important;
    box-shadow: 0 4px 6px rgba(14, 165, 233, 0.2) !important;
}
.stButton > button[kind="primary"]:hover {
    box-shadow: 0 4px 12px rgba(14, 165, 233, 0.4) !important;
    filter: brightness(1.2);
}

/* —— File uploader —— */
.stFileUploader > div {
    border: 2px dashed var(--accent-color) !important;
    border-radius: 10px !important;
    background-color: var(--bg-surface) !important;
    transition: border-color .2s !important;
}
.stFileUploader > div:hover { border-color: var(--blue) !important; }

/* —— Badge-style severity pills —— */
.badge-critico  { color: #FFFFFF !important; background: #EF4444; padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 0.8rem; }
.badge-alto     { color: #FFFFFF !important; background: #F59E0B; padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 0.8rem; }
.badge-medio    { color: #FFFFFF !important; background: #EAB308; padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 0.8rem; }
.badge-bajo     { color: #FFFFFF !important; background: #10B981; padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 0.8rem; }
.badge-info     { color: #FFFFFF !important; background: #0EA5E9; padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 0.8rem; }

/* —— Pulse animation for online dot —— */
@keyframes pulse {
    0%   { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.5); }
    70%  { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
    100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
}
.online-dot {
    display: inline-block;
    width: 8px; height: 8px;
    background: var(--green);
    border-radius: 50%;
    animation: pulse 1.5s infinite;
    margin-right: 6px;
    vertical-align: middle;
}


/* —— Alert banner SBS —— */
.sbs-alert-banner {
    background: linear-gradient(135deg, rgba(239, 68, 68, 0.14), rgba(245, 158, 11, 0.10));
    border: 1px solid rgba(239, 68, 68, 0.38);
    border-left: 4px solid #EF4444;
    border-radius: 12px;
    padding: 0.9rem 1.15rem;
    margin-bottom: 1.25rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
}

</style>
"""

LIGHT_THEME_CSS = """
<style>
:root {
    --bg-base: #F8FAFC !important;
    --bg-surface: #FFFFFF !important;
    --bg-surface-elevated: #F1F5F9 !important;
    --text-primary: #0F172A !important;
    --text-secondary: #475569 !important;
    --border-color: rgba(15, 23, 42, 0.14) !important;
    --border-accent: rgba(14, 165, 233, 0.45) !important;
    --glass-bg: rgba(255, 255, 255, 0.92) !important;
    --primary-color: #0284C7 !important;
    --background-color: #F8FAFC !important;
    --secondary-background-color: #F1F5F9 !important;
    --text-color: #0F172A !important;
}
.stApp, header[data-testid="stHeader"], [data-testid="stAppViewContainer"] {
    background: radial-gradient(circle at 12% 8%, rgba(14, 165, 233, 0.08), transparent 38%),
                radial-gradient(circle at 88% 12%, rgba(99, 102, 241, 0.06), transparent 34%),
                #F8FAFC !important;
    color: #0F172A !important;
}
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #F1F5F9 0%, #E2E8F0 100%) !important;
    border-right: 1px solid rgba(15, 23, 42, 0.12) !important;
}
[data-testid="stSidebar"] * {
    color: #0F172A !important;
}
[data-testid="stSidebar"] .stButton > button {
    background-color: rgba(255, 255, 255, 0.78) !important;
    border: 1px solid rgba(15, 23, 42, 0.08) !important;
}
[data-testid="stSidebar"] .stButton > button[kind="primary"] {
    color: #FFFFFF !important;
}
[data-testid="stSidebar"] .stButton > button[kind="primary"] * {
    color: #FFFFFF !important;
}
div[data-testid="stVerticalBlock"] > div[data-testid="stVerticalBlockBorderWrapper"],
div[data-testid="stForm"] {
    background: #FFFFFF !important;
    border: 1px solid rgba(15, 23, 42, 0.12) !important;
    box-shadow: 0 6px 20px -6px rgba(15, 23, 42, 0.08) !important;
}
div[data-testid="stMetric"], .posture-card {
    background: #FFFFFF !important;
    border-color: rgba(15, 23, 42, 0.12) !important;
}
.posture-value { color: #0F172A !important; }
div[data-testid="stMetricValue"] { color: #0284C7 !important; }
.stButton > button {
    background-color: #FFFFFF !important;
    color: #0F172A !important;
    border: 1px solid rgba(15, 23, 42, 0.16) !important;
}
.stButton > button[kind="primary"] {
    background-color: #0EA5E9 !important;
    color: #FFFFFF !important;
}
.stSelectbox > div > div,
.stTextInput > div > div > input,
.stTextArea textarea {
    background-color: #FFFFFF !important;
    color: #0F172A !important;
}
</style>
"""

VIEWPORT_META = """
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="google" content="notranslate">
"""

def inject_css(theme: str = "dark") -> None:
    """Call once per render pass to inject base styles, theme.css, and optional light-mode overrides."""
    import streamlit as st
    import os

    # Inyectar META
    st.markdown(VIEWPORT_META, unsafe_allow_html=True)

    # Inyectar GLOBAL CSS
    st.markdown(GLOBAL_CSS, unsafe_allow_html=True)

    # Inyectar CSS de tema base
    css_path = os.path.join(os.path.dirname(__file__), '..', '..', '..', 'assets', 'css', 'theme.css')
    if os.path.exists(css_path):
        with open(css_path, "r", encoding="utf-8") as f:
            st.markdown(f"<style>\n{f.read()}\n</style>", unsafe_allow_html=True)

    if str(theme).lower() == "light":
        st.markdown(LIGHT_THEME_CSS, unsafe_allow_html=True)

def severity_icon(severity: str) -> str:
    from app.common.severity import SEVERITY_ICONS
    return SEVERITY_ICONS.get(severity, "ℹ️")

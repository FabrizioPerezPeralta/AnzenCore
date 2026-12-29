from datetime import datetime, timezone
from hashlib import pbkdf2_hmac, sha256

from supabase import create_client

from app.dashboard.config.settings import get_supabase_settings


class SupabaseModel:
    def __init__(self):
        settings = get_supabase_settings()
        self.supabase = create_client(settings["url"], settings["service_role_key"])

    @staticmethod
    def _hash_password(password: str) -> str:
        """Hash password with PBKDF2-HMAC-SHA256 (key-stretching, Sonar S5344 compliant)."""
        dk = pbkdf2_hmac("sha256", password.encode(), b"anzencore", 260_000)
        return dk.hex()

    @staticmethod
    def _hash_password_legacy(password: str) -> str:
        """Legacy SHA-256 hash used before PBKDF2 migration."""
        return sha256(password.encode()).hexdigest()

    def _upgrade_password(self, user_id: str, password: str) -> None:
        """Silently re-hash a legacy password to PBKDF2 on first successful login."""
        new_hash = self._hash_password(password)
        self.supabase.table("usuarios").update({"password": new_hash}).eq("id", user_id).execute()

    def authenticate(self, username, password):
        # 1. Try current PBKDF2 hash
        hashed = self._hash_password(password)
        res = (
            self.supabase.table("usuarios")
            .select("*")
            .eq("username", username)
            .eq("password", hashed)
            .execute()
        )
        if res.data:
            return res

        # 2. Fall back to legacy SHA-256 hash (users created before PBKDF2 migration)
        legacy_hash = self._hash_password_legacy(password)
        res_legacy = (
            self.supabase.table("usuarios")
            .select("*")
            .eq("username", username)
            .eq("password", legacy_hash)
            .execute()
        )
        if res_legacy.data:
            # Upgrade stored hash transparently so next login uses PBKDF2
            self._upgrade_password(res_legacy.data[0]["id"], password)
            return res_legacy

        return res  # empty result → login failed


    def user_exists(self, username):
        return (
            self.supabase.table("usuarios")
            .select("id")
            .eq("username", username)
            .limit(1)
            .execute()
        )

    def register(self, username, password):
        hashed = self._hash_password(password)
        return (
            self.supabase.table("usuarios")
            .insert({"username": username, "password": hashed})
            .execute()
        )

    def update_ping(self, user_id):
        return (
            self.supabase.table("usuarios")
            .update({"last_ping": datetime.now(timezone.utc).isoformat()})
            .eq("id", user_id)
            .execute()
        )

    def get_online_users(self, time_limit):
        return (
            self.supabase.table("usuarios")
            .select("username")
            .gt("last_ping", time_limit)
            .execute()
        )

    def get_vulnerabilities(self, user_id):
        return (
            self.supabase.table("vulnerabilidades")
            .select("*")
            .eq("user_id", user_id)
            .order("fecha", desc=True)
            .execute()
        )

    def save_vulnerabilities(self, rows: list) -> None:
        """Inserta uno o varios reportes en la tabla vulnerabilidades."""
        if not rows:
            return
        self.supabase.table("vulnerabilidades").insert(rows).execute()

    def get_apk_scans(self, user_id):
        return (
            self.supabase.table("apk_scans")
            .select(
                "id, user_id, file_name, file_size_bytes, file_hash_sha256, "
                "package_name, app_name, version_name, version_code, "
                "status, severity_max, findings_count, summary, error_message, "
                "created_at, started_at, finished_at"
            )
            .eq("user_id", user_id)
            .order("created_at", desc=True)
            .execute()
        )

    def create_apk_scan(self, payload):
        return self.supabase.table("apk_scans").insert(payload).execute()

    def update_apk_scan(self, scan_id, payload):
        return (
            self.supabase.table("apk_scans")
            .update(payload)
            .eq("id", scan_id)
            .execute()
        )

    def get_apk_findings(self, scan_id):
        return (
            self.supabase.table("apk_findings")
            .select("*")
            .eq("scan_id", scan_id)
            .order("severity", desc=True)
            .execute()
        )

    def get_apk_artifacts(self, scan_id):
        return (
            self.supabase.table("apk_artifacts")
            .select("*")
            .eq("scan_id", scan_id)
            .order("artifact_type")
            .execute()
        )

    def create_apk_findings(self, findings):
        if not findings:
            return None
        return self.supabase.table("apk_findings").insert(findings).execute()

    def create_apk_artifacts(self, artifacts):
        if not artifacts:
            return None
        return self.supabase.table("apk_artifacts").insert(artifacts).execute()

    def create_report_export(self, payload):
        return self.supabase.table("report_exports").insert(payload).execute()

    # ── Consultas globales read-only para alimentación híbrida RAG / DWH ──

    def get_all_apk_scans(self, limit: int = 500):
        return (
            self.supabase.table("apk_scans")
            .select(
                "id, user_id, file_name, file_size_bytes, file_hash_sha256, "
                "package_name, app_name, version_name, version_code, "
                "status, severity_max, findings_count, summary, error_message, "
                "created_at, started_at, finished_at"
            )
            .order("created_at", desc=True)
            .limit(limit)
            .execute()
        )

    def get_all_apk_findings(self, limit: int = 2000):
        return (
            self.supabase.table("apk_findings")
            .select("*")
            .limit(limit)
            .execute()
        )

    def get_all_apk_artifacts(self, limit: int = 1000):
        return (
            self.supabase.table("apk_artifacts")
            .select("*")
            .limit(limit)
            .execute()
        )

    def get_all_vulnerabilities(self, limit: int = 500):
        return (
            self.supabase.table("vulnerabilidades")
            .select("*")
            .order("fecha", desc=True)
            .limit(limit)
            .execute()
        )

    def get_map_categoria_ods(self, limit: int = 200):
        return (
            self.supabase.table("map_categoria_ods")
            .select("*")
            .limit(limit)
            .execute()
        )

    def query_apk_scans_filtered(
        self,
        file_name_contains: str | None = None,
        severity_max: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 200,
    ):
        """Consulta filtrada directa en vivo sobre la tabla relacional `apk_scans` de Supabase."""
        q = self.supabase.table("apk_scans").select(
            "id, user_id, file_name, file_size_bytes, file_hash_sha256, "
            "package_name, app_name, version_name, version_code, "
            "status, severity_max, findings_count, summary, error_message, "
            "created_at, started_at, finished_at"
        )
        if file_name_contains:
            q = q.ilike("file_name", f"%{file_name_contains}%")
        if severity_max:
            q = q.ilike("severity_max", f"%{severity_max}%")
        if date_from:
            q = q.gte("created_at", date_from)
        if date_to:
            q = q.lte("created_at", date_to)
        return q.order("created_at", desc=True).limit(limit).execute()

    def query_apk_findings_filtered(
        self,
        scan_ids: list | None = None,
        severity: str | None = None,
        finding_type: str | None = None,
        cwe: str | None = None,
        limit: int = 1000,
    ):
        """Consulta filtrada directa en vivo sobre `apk_findings` en Supabase."""
        q = self.supabase.table("apk_findings").select("*")
        if scan_ids:
            q = q.in_("scan_id", scan_ids)
        if severity:
            q = q.ilike("severity", f"%{severity}%")
        if finding_type:
            q = q.eq("finding_type", finding_type)
        if cwe:
            q = q.ilike("cwe", f"%{cwe}%")
        return q.limit(limit).execute()

    def query_apk_artifacts_filtered(
        self,
        scan_ids: list | None = None,
        artifact_type: str | None = None,
        value_contains: str | None = None,
        limit: int = 500,
    ):
        """Consulta filtrada directa en vivo sobre `apk_artifacts` en Supabase."""
        q = self.supabase.table("apk_artifacts").select("*")
        if scan_ids:
            q = q.in_("scan_id", scan_ids)
        if artifact_type:
            q = q.ilike("artifact_type", f"%{artifact_type}%")
        if value_contains:
            q = q.ilike("artifact_value", f"%{value_contains}%")
        return q.limit(limit).execute()

    def get_table_summary(self) -> dict:
        """Retorna un resumen de conteos por tabla relacional para observabilidad híbrida RAG."""
        summary = {"connected": False, "tables": {}, "error": None}
        table_names = ("apk_scans", "apk_findings", "apk_artifacts", "vulnerabilidades", "map_categoria_ods")
        try:
            counts = {}
            for tbl in table_names:
                try:
                    res = self.supabase.table(tbl).select("id", count="exact").limit(1).execute()
                    cnt = getattr(res, "count", None)
                    if cnt is None and isinstance(getattr(res, "data", None), list):
                        cnt = len(res.data)
                    counts[tbl] = int(cnt or 0)
                except Exception:
                    counts[tbl] = 0
            summary["connected"] = True
            summary["tables"] = counts
        except Exception as exc:
            summary["error"] = str(exc)
        return summary

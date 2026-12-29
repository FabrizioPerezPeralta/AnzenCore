"""Pruebas unitarias para las nuevas reglas ampliadas de análisis estático en ApkAnalyzer."""

from io import BytesIO
import zipfile

from app.dashboard.services.apk_analyzer import ApkAnalyzer


def _make_apk(files: dict[str, str | bytes]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_apk_analyzer_detects_debug_certificate_and_metadata():
    apk = _make_apk(
        {
            "AndroidManifest.xml": (
                '<manifest package="pe.com.fintech.demo" android:versionName="1.2.0" '
                'android:minSdkVersion="21" android:targetSdkVersion="34">'
                '<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>'
                "</manifest>"
            ),
            "classes.dex": "safe content",
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0",
            "META-INF/CERT.RSA": b"CN=Android Debug, O=Android, C=US",
        }
    )

    res = ApkAnalyzer().analyze(apk)
    types = {f.finding_type for f in res.findings}
    art_types = {a.artifact_type for a in res.artifacts}

    assert res.status == "completed"
    assert "debug_certificate" in types
    assert "manifest_misconfiguration" in types
    assert "permission" in types
    assert {"signature_file", "package_name", "version_name", "min_sdk", "target_sdk"}.issubset(art_types)


def test_apk_analyzer_detects_unsigned_apk():
    apk = _make_apk(
        {
            "AndroidManifest.xml": "<manifest />",
            "classes.dex": "dex",
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0",
        }
    )
    res = ApkAnalyzer().analyze(apk)
    assert any(f.finding_type == "unsigned_apk" for f in res.findings)


def test_apk_analyzer_detects_extended_sast_rules_and_secrets():
    code = """
    String gh = "ghp_1234567890abcdefghijklmnopqrstuvwx";
    openFileOutput("vault", MODE_WORLD_READABLE);
    Log.d("AUTH", "user password=" + pwd);
    webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
    PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_MUTABLE);
    DexClassLoader loader = new DexClassLoader(path, opt, null, parent);
    String url = "https://192.168.10.50:8443/pay";
    ClipboardManager cm = getSystemService();
    OkHttpClient client = new OkHttpClient();
    """
    apk = _make_apk(
        {
            "AndroidManifest.xml": "<manifest />",
            "classes.dex": code,
        }
    )
    res = ApkAnalyzer().analyze(apk)
    types = {f.finding_type for f in res.findings}

    assert "hardcoded_secret" in types
    assert "insecure_storage" in types
    assert "sensitive_logging" in types
    assert "webview_file_access" in types
    assert "insecure_intent" in types
    assert "dynamic_code_loading" in types
    assert "hardcoded_ip" in types
    assert "clipboard_leak" in types
    assert "missing_certificate_pinning" in types
    assert "lack_of_root_detection" in types

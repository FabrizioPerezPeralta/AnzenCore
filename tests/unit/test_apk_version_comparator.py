"""Pruebas unitarias para el Comparativo de Versiones de APK (`ApkVersionComparator`)."""

from io import BytesIO
import zipfile

from app.dashboard.services.apk_version_comparator import ApkVersionComparator


def _build_apk(files: dict[str, str | bytes]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_comparator_detects_improvement_between_versions():
    v1_bytes = _build_apk(
        {
            "AndroidManifest.xml": '<manifest android:debuggable="true" android:allowBackup="true" />',
            "classes.dex": (
                "http://api.legacy.example.com/login "
                "Log.d('TAG', 'token=' + jwt); "
                "openFileOutput('x', MODE_WORLD_READABLE);"
            ),
        }
    )
    v2_bytes = _build_apk(
        {
            "AndroidManifest.xml": '<manifest android:debuggable="false" android:allowBackup="false" />',
            "classes.dex": "https://api.secure.example.com/login",
        }
    )

    comp = ApkVersionComparator.compare_apk_bytes("MiApp_v1.0.apk", v1_bytes, "MiApp_v2.0.apk", v2_bytes)

    assert comp["mismo_binario"] is False
    assert comp["veredicto"] == "MEJORA SIGNIFICATIVA"
    assert comp["delta_security_score"] > 0
    assert comp["tasa_remediacion_pct"] == 100.0
    assert len(comp["solucionados"]) >= 3
    assert len(comp["nuevos"]) == 0
    assert comp["riesgo_financiero_reducido_pen"] > 0

    md = ApkVersionComparator.build_markdown_report(comp)
    assert "MEJORA SIGNIFICATIVA" in md
    assert "MiApp_v1.0.apk" in md and "MiApp_v2.0.apk" in md


def test_comparator_detects_same_binary():
    raw = _build_apk({"AndroidManifest.xml": "<manifest />", "classes.dex": "same"})
    comp = ApkVersionComparator.compare_apk_bytes("App_v1.apk", raw, "App_v1_copy.apk", raw)
    assert comp["mismo_binario"] is True
    assert comp["veredicto"] == "SIN CAMBIOS (MISMO BINARIO)"


def test_comparator_detects_security_regression():
    base_scan = {"file_name": "App_v1.apk", "file_hash_sha256": "aaa", "file_size_bytes": 1000}
    new_scan = {"file_name": "App_v2.apk", "file_hash_sha256": "bbb", "file_size_bytes": 1200}

    comp = ApkVersionComparator.compare(
        base_scan=base_scan,
        base_findings=[],
        new_scan=new_scan,
        new_findings=[
            {"finding_type": "hardcoded_secret", "title": "AWS Key", "severity": "Critico"}
        ],
    )
    assert comp["veredicto"] == "REGRESIÓN DE SEGURIDAD"
    assert len(comp["nuevos"]) == 1
    assert comp["delta_security_score"] < 0
    assert comp["delta_sbs_pct"] < 0
    assert len(comp["tabla_comparativa_metricas"]) >= 8
    assert len(comp["clases_nuevas"]) == 1


def test_comparator_multi_apk_matrix_and_sbs_masvs_deltas():
    items = [
        (
            {"file_name": "AppA_v1.apk", "fecha_iso": "2026-01-10", "sector": "Fintech"},
            [
                {"finding_type": "hardcoded_secret", "title": "API Key", "severity": "Critico"},
                {"finding_type": "insecure_storage", "title": "SQLite sin cifrar", "severity": "Alto"},
            ],
        ),
        (
            {"file_name": "AppB_v2.apk", "fecha_iso": "2026-06-15", "sector": "Fintech"},
            [
                {"finding_type": "insecure_storage", "title": "SharedPrefs sin cifrar", "severity": "Alto"},
            ],
        ),
        (
            {"file_name": "AppC_Clean.apk", "fecha_iso": "2026-10-20", "sector": "Salud"},
            [],
        ),
    ]
    multi = ApkVersionComparator.compare_multiple(items)
    assert multi["total_apks"] == 3
    assert len(multi["tabla_matriz"]) == 3
    assert multi["mejor_apk"]["Aplicación APK"] == "AppC_Clean.apk"
    assert multi["mejor_apk"]["Security Score"] == 100.0
    assert any(c["tipo"] == "insecure_storage" and c["apks_afectados"] == 2 for c in multi["vulnerabilidades_comunes"])


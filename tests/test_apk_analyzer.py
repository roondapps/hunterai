import io
import zipfile

import pytest

from apk_analyzer import APKAnalysisError, analyze_apk_bytes
from auth_policy import permission_allowed, required_permission


def make_apk(manifest: str, dex: bytes = b"") -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        if dex:
            archive.writestr("classes.dex", dex)
    return stream.getvalue()


BASE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="com.example.demo">
 <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="27" />
 <uses-permission android:name="android.permission.RECORD_AUDIO" />
 <application android:debuggable="true" android:allowBackup="true"
  android:usesCleartextTraffic="true">
  <activity android:name=".MainActivity" android:exported="true" />
 </application>
</manifest>"""


def test_static_apk_analysis_detects_manifest_risk_and_returns_unverified_signals():
    report = analyze_apk_bytes(make_apk(BASE_MANIFEST), "../../private-name.apk")

    assert report["analysis_mode"] == "static_only"
    assert report["execution_performed"] is False
    assert report["filename"] == "private-name.apk"
    assert report["manifest"]["package"] == "com.example.demo"
    assert report["manifest"]["target_sdk"] == 27
    assert report["summary"]["all_findings_unverified"] is True
    rule_ids = {item["rule_id"] for item in report["findings"]}
    assert {"APK-MANIFEST-001", "APK-MANIFEST-002", "APK-NET-001", "APK-PLATFORM-001", "APK-COMP-001", "APK-PERM-001"} <= rule_ids


def test_static_analysis_detects_code_indicators_without_disclosing_secret_value():
    secret = b"AIza" + b"A" * 35
    dex = b"setJavaScriptEnabled addJavascriptInterface " + secret + b" password='do-not-leak-this-value'"
    report = analyze_apk_bytes(make_apk(BASE_MANIFEST, dex))

    assert any(item["rule_id"] == "APK-CODE-001" for item in report["findings"])
    assert any(item["rule_id"] == "APK-SECRET-001" for item in report["findings"])
    serialized = str(report)
    assert secret.decode() not in serialized
    assert "do-not-leak-this-value" not in serialized


def test_invalid_zip_is_rejected():
    with pytest.raises(APKAnalysisError, match="valid APK"):
        analyze_apk_bytes(b"not an apk")


def test_missing_manifest_is_rejected():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("classes.dex", b"")
    with pytest.raises(APKAnalysisError, match="AndroidManifest"):
        analyze_apk_bytes(stream.getvalue())


def test_zip_slip_entries_are_rejected():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", BASE_MANIFEST)
        archive.writestr("../escape.txt", "not extracted")
    with pytest.raises(APKAnalysisError, match="unsafe archive paths"):
        analyze_apk_bytes(stream.getvalue())


def test_apk_endpoint_requires_scan_permission_and_is_fail_closed():
    assert required_permission("POST", "/api/v1/apk/analyze") == "scans.run"
    assert permission_allowed("analyst", "POST", "/api/v1/apk/analyze") is True
    assert permission_allowed("viewer", "POST", "/api/v1/apk/analyze") is False
    assert required_permission("GET", "/api/v1/apk/analyze") == "__deny__"

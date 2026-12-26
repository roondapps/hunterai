import io
import zipfile

import pytest

from apk_analyzer import APKAnalysisError, analyze_apk_bytes
from auth_policy import permission_allowed, required_permission


def make_apk(manifest: str, dex: bytes = b"", extra_files: dict[str, str] | None = None) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        if dex:
            archive.writestr("classes.dex", dex)
        for name, content in (extra_files or {}).items():
            archive.writestr(name, content)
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



def test_legacy_target_sdk_without_cleartext_setting_and_implicit_exported_component_are_flagged():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.legacy">
      <uses-sdk android:targetSdkVersion="27" />
      <application>
        <activity android:name=".ShareActivity">
          <intent-filter><action android:name="android.intent.action.SEND" /></intent-filter>
        </activity>
      </application>
    </manifest>"""
    report = analyze_apk_bytes(make_apk(manifest))
    rules = {item["rule_id"] for item in report["findings"]}

    assert "APK-NET-002" in rules
    assert "APK-COMP-001" in rules
    exported = report["manifest"]["exported_components"]
    assert exported[0]["exported_inferred"] is True


def test_network_security_config_cleartext_user_ca_and_debug_overrides_are_detected():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.network">
      <uses-sdk android:targetSdkVersion="35" />
      <application android:networkSecurityConfig="@xml/network_security_config" />
    </manifest>"""
    network_config = """<network-security-config>
      <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="system" /><certificates src="user" /></trust-anchors>
      </base-config>
      <debug-overrides><trust-anchors><certificates src="user" /></trust-anchors></debug-overrides>
    </network-security-config>"""
    report = analyze_apk_bytes(make_apk(
        manifest,
        extra_files={"res/xml/network_security_config.xml": network_config},
    ))
    rules = {item["rule_id"] for item in report["findings"]}

    assert {"APK-NET-003", "APK-NET-004", "APK-NET-005"} <= rules
    assert "res/xml/network_security_config.xml" in report["manifest"]["network_security_xml"]

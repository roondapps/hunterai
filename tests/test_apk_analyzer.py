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



def test_apk_sbom_includes_embedded_maven_metadata_and_native_files():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.sbom">
      <uses-sdk android:targetSdkVersion="35" />
      <application />
    </manifest>"""
    report = analyze_apk_bytes(make_apk(
        manifest,
        extra_files={
            "META-INF/maven/com.example/library-one/pom.properties":
                "groupId=com.example\nartifactId=library-one\nversion=1.2.3\n",
            "META-INF/kotlin-stdlib.version": "2.0.21\n",
            "lib/arm64-v8a/libsample.so": "binary-placeholder",
        },
    ))

    sbom = report["sbom"]
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["properties"][0]["value"] == report["sha256"]
    purls = {item.get("purl") for item in sbom["components"]}
    assert "pkg:maven/com.example/library-one@1.2.3" in purls
    assert "pkg:generic/kotlin-stdlib@2.0.21" in purls
    assert report["archive"]["dependency_inventory"]["identified_components"] == 2
    assert report["archive"]["dependency_inventory"]["native_library_files"] == 1


def test_apk_sbom_ignores_incomplete_metadata_and_never_exports_unrelated_properties():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.sbom">
      <application />
    </manifest>"""
    report = analyze_apk_bytes(make_apk(
        manifest,
        extra_files={
            "META-INF/maven/com.example/incomplete/pom.properties":
                "groupId=com.example\nartifactId=incomplete\n",
            "META-INF/maven/com.example/unsafe/pom.properties":
                "groupId=com.example\nartifactId=unsafe\nversion=1.0\npassword=must-not-appear\n",
            "META-INF/invalid.version": "not a version with spaces",
        },
    ))
    components = report["sbom"]["components"]
    assert len(components) == 1
    assert components[0]["name"] == "unsafe"
    assert "must-not-appear" not in str(report["sbom"])
    assert "password" not in str(report["sbom"])



def test_dex_analysis_detects_webview_api_and_http_literals_without_claiming_runtime_use(monkeypatch):
    import apk_analyzer

    def fake_extract(data):
        return {
            "setAllowUniversalAccessFromFileURLs",
            "setAllowFileAccess",
            "setMixedContentMode",
            "PendingIntent",
            "FLAG_MUTABLE",
            "http://api.example.test/v1",
        }, {
            "Landroid/webkit/WebView;->setAllowFileAccess",
            "Landroid/webkit/WebSettings;->setMixedContentMode",
        }

    monkeypatch.setattr(apk_analyzer, "_extract_dex_signals", fake_extract)
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.dex">
      <uses-sdk android:targetSdkVersion="35" />
      <application />
    </manifest>"""
    report = analyze_apk_bytes(make_apk(manifest, dex=b"DEX-placeholder"))

    rules = {item["rule_id"] for item in report["findings"]}
    assert {"APK-DEX-001", "APK-DEX-002", "APK-DEX-003", "APK-DEX-004", "APK-DEX-005"} <= rules
    assert report["archive"]["dex_analysis"][0]["parsed"] is True
    assert report["archive"]["dex_analysis"][0]["http_url_literal_count"] == 1
    assert all(item["verification_status"] == "unverified" for item in report["findings"] if item["rule_id"].startswith("APK-DEX-"))


def test_dex_analysis_is_bounded_and_reports_parser_unavailable(monkeypatch):
    import apk_analyzer

    def fail_extract(data):
        raise RuntimeError("parser failure")

    monkeypatch.setattr(apk_analyzer, "_extract_dex_signals", fail_extract)
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.dex">
      <application />
    </manifest>"""
    report = analyze_apk_bytes(make_apk(manifest, dex=b"DEX-placeholder"))

    assert report["archive"]["dex_analysis"][0]["parsed"] is False
    assert report["archive"]["dex_analysis"][0]["reason"] == "dex_parser_unavailable_or_unsupported"


def test_manifest_reports_browsable_deep_links_and_flags_custom_scheme_without_claiming_exploit():
    manifest = """<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.links">
      <uses-sdk android:targetSdkVersion="35" />
      <application>
        <activity android:name=".LinkActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.DEFAULT" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="exampleapp" android:host="open" />
          </intent-filter>
          <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.BROWSABLE" />
            <data android:scheme="https" android:host="links.example.test" />
          </intent-filter>
        </activity>
      </application>
    </manifest>"""
    report = analyze_apk_bytes(make_apk(manifest))
    links = report["manifest"]["deep_links"]
    assert len(links) == 2
    assert any(link["link_type"] == "custom" for link in links)
    assert any(link["link_type"] == "web" and link["auto_verify"] is False for link in links)
    rules = {item["rule_id"]: item for item in report["findings"]}
    assert "APK-LINK-001" in rules
    assert "APK-LINK-002" in rules
    assert all(rules[rule]["verification_status"] == "unverified" for rule in ("APK-LINK-001", "APK-LINK-002"))
    assert "does not prove" in rules["APK-LINK-001"]["description"]


def test_manifest_does_not_treat_non_browsable_view_intent_as_deep_link():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
      package="com.example.links">
      <application>
        <activity android:name=".InternalActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.VIEW" />
            <category android:name="android.intent.category.DEFAULT" />
            <data android:scheme="exampleapp" />
          </intent-filter>
        </activity>
      </application>
    </manifest>"""
    report = analyze_apk_bytes(make_apk(manifest))
    assert report["manifest"]["deep_links"] == []
    assert "APK-LINK-001" not in {item["rule_id"] for item in report["findings"]}

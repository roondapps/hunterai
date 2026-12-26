"""Static, non-executing Android APK security analysis.

All findings are heuristic signals until a human validates them. APKs are never
installed, launched, or sent to a remote service by this module.
"""
from __future__ import annotations

import hashlib
import io
import re
import tempfile
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_APK_BYTES = 200 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_SCANNED_FILE_BYTES = 32 * 1024 * 1024

SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS": ("high", "SMS read access"),
    "android.permission.RECEIVE_SMS": ("high", "SMS receive access"),
    "android.permission.SEND_SMS": ("high", "SMS send access"),
    "android.permission.READ_CALL_LOG": ("high", "Call log access"),
    "android.permission.WRITE_CALL_LOG": ("high", "Call log modification"),
    "android.permission.READ_CONTACTS": ("medium", "Contacts read access"),
    "android.permission.WRITE_CONTACTS": ("medium", "Contacts modification"),
    "android.permission.RECORD_AUDIO": ("medium", "Microphone access"),
    "android.permission.CAMERA": ("medium", "Camera access"),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", "Precise location access"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("high", "Background location access"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "Package installation request"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "Overlay window access"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "Broad installed-app visibility"),
    "android.permission.READ_EXTERNAL_STORAGE": ("medium", "Shared storage read access"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("high", "Broad shared-storage access"),
}

SECRET_PATTERNS = [
    ("private-key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("generic-secret-assignment", re.compile(
        rb"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    )),
]
SUSPICIOUS_CODE = [
    ("webview-javascript", b"setJavaScriptEnabled"),
    ("webview-js-bridge", b"addJavascriptInterface"),
    ("trust-all-certificate", b"X509TrustManager"),
    ("hostname-verifier", b"ALLOW_ALL_HOSTNAME_VERIFIER"),
    ("weak-crypto", b"DES/CBC"),
    ("weak-crypto-rc4", b"RC4"),
]


class APKAnalysisError(ValueError):
    """Raised when an APK is invalid or exceeds safe analysis limits."""


def _android_attr(node: ET.Element, name: str, default: str | None = None) -> str | None:
    return node.attrib.get(ANDROID_NS + name, default)


def _bool_attr(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"true", "1"}


def _finding(
    rule_id: str, title: str, severity: str, confidence: str,
    description: str, remediation: str, files: list[str] | None = None,
    signals: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "verification_status": "unverified",
        "description": description,
        "remediation": remediation,
        "evidence": {"files": sorted(set(files or [])), "signals": sorted(set(signals or []))},
    }


def _parse_manifest(manifest: bytes, apk_path: str) -> ET.Element:
    try:
        return ET.fromstring(manifest)
    except ET.ParseError:
        pass
    try:
        from androguard.core.apk import APK
        parsed = APK(apk_path)
        xml_root = parsed.get_android_manifest_xml()
        if xml_root is None:
            raise APKAnalysisError("Android manifest could not be decoded")
        # Androguard returns an lxml element; serialize to a bounded XML byte string.
        from lxml import etree
        return ET.fromstring(etree.tostring(xml_root, encoding="utf-8"))
    except APKAnalysisError:
        raise
    except Exception as exc:
        raise APKAnalysisError("Binary Android manifest could not be decoded") from exc


def _inspect_manifest(root: ET.Element, findings: list[dict[str, Any]]) -> dict[str, Any]:
    package = root.attrib.get("package", "unknown")
    try:
        target_sdk_node = root.find("uses-sdk")
        target_sdk = int(_android_attr(target_sdk_node, "targetSdkVersion", "0")) if target_sdk_node is not None else 0
    except (TypeError, ValueError):
        target_sdk = 0

    app = root.find("application")
    if app is None:
        raise APKAnalysisError("Android manifest has no application element")

    if _bool_attr(_android_attr(app, "debuggable")):
        findings.append(_finding(
            "APK-MANIFEST-001", "Debuggable application enabled", "high", "high",
            "The release manifest explicitly enables android:debuggable. This can expose debugging interfaces and application internals on installed builds.",
            "Disable android:debuggable for release builds and verify the final signed artifact.",
            ["AndroidManifest.xml"],
        ))
    if _bool_attr(_android_attr(app, "allowBackup")):
        findings.append(_finding(
            "APK-MANIFEST-002", "Application backup is enabled", "medium", "medium",
            "The manifest permits Android backup. Sensitive app data may be included depending on backup rules and device policy.",
            "Review backup rules and exclude credentials, tokens, and sensitive user data; disable backup if it is not required.",
            ["AndroidManifest.xml"],
        ))
    if _bool_attr(_android_attr(app, "usesCleartextTraffic")):
        findings.append(_finding(
            "APK-NET-001", "Cleartext network traffic is permitted", "high", "high",
            "The application manifest explicitly permits cleartext HTTP traffic.",
            "Disable cleartext traffic and use HTTPS with normal certificate validation. Add narrowly scoped exceptions only when essential.",
            ["AndroidManifest.xml"],
        ))
    if target_sdk and target_sdk < 28:
        findings.append(_finding(
            "APK-PLATFORM-001", "Outdated Android target SDK", "medium", "high",
            f"The APK targets Android API level {target_sdk}, which predates current platform security defaults.",
            "Upgrade the target SDK to a currently supported Android API level and retest compatibility.",
            ["AndroidManifest.xml"], [f"targetSdkVersion={target_sdk}"],
        ))

    permissions = sorted({
        node.attrib.get(ANDROID_NS + "name", "")
        for node in list(root)
        if node.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
    } - {""})
    for permission in permissions:
        info = SENSITIVE_PERMISSIONS.get(permission)
        if info:
            severity, label = info
            findings.append(_finding(
                "APK-PERM-001", f"Sensitive permission requested: {label}", severity, "medium",
                f"The APK requests {permission}. A permission is not proof of misuse; verify that the feature is necessary and requested at runtime with user context.",
                "Remove unused permissions, request sensitive access only when needed, and explain the purpose clearly to users.",
                ["AndroidManifest.xml"], [permission],
            ))

    components = []
    unprotected_exported = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for node in app.findall(tag):
            name = _android_attr(node, "name", "unnamed") or "unnamed"
            exported = _android_attr(node, "exported")
            permission = _android_attr(node, "permission") or _android_attr(app, "permission")
            if exported is not None and _bool_attr(exported):
                components.append({"type": tag, "name": name, "exported": True, "permission_protected": bool(permission)})
                if not permission:
                    unprotected_exported.append(f"{tag}:{name}")
    if unprotected_exported:
        findings.append(_finding(
            "APK-COMP-001", "Exported Android components lack an explicit permission", "high", "medium",
            "One or more components are exported without a component or application permission. External apps may be able to invoke them; exploitability depends on component behavior and platform rules.",
            "Set android:exported=false unless external access is required. For required exports, enforce signature-level permissions and validate all incoming intents and data.",
            ["AndroidManifest.xml"], unprotected_exported,
        ))

    return {
        "package": package,
        "target_sdk": target_sdk or None,
        "permissions": permissions,
        "exported_components": components,
    }


def analyze_apk_bytes(payload: bytes, filename: str = "uploaded.apk") -> dict[str, Any]:
    """Analyze APK structure and static indicators without executing the package."""
    if not isinstance(payload, bytes) or not payload:
        raise APKAnalysisError("APK content is empty")
    if len(payload) > MAX_APK_BYTES:
        raise APKAnalysisError("APK exceeds the 200 MiB analysis limit")
    if not zipfile.is_zipfile(io.BytesIO(payload)):
        raise APKAnalysisError("File is not a valid APK/ZIP archive")

    findings: list[dict[str, Any]] = []
    file_names: list[str] = []
    dex_files: list[str] = []
    secret_file_hits: dict[str, list[str]] = {}
    code_signals: dict[str, list[str]] = {}
    total_uncompressed = 0

    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise APKAnalysisError("APK contains too many archive entries")
        for info in infos:
            path = info.filename
            # Reject path traversal even though analysis never extracts files.
            normalized = Path(path)
            if normalized.is_absolute() or ".." in normalized.parts:
                raise APKAnalysisError("APK contains unsafe archive paths")
            if info.is_dir():
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                raise APKAnalysisError("APK expands beyond the 512 MiB analysis limit")
            file_names.append(path)
            if path == "AndroidManifest.xml":
                if info.file_size > 4 * 1024 * 1024:
                    raise APKAnalysisError("Android manifest exceeds the 4 MiB analysis limit")
            if re.fullmatch(r"classes(?:\d+)?\.dex", path):
                dex_files.append(path)

        if "AndroidManifest.xml" not in file_names:
            raise APKAnalysisError("APK is missing AndroidManifest.xml")

        manifest_bytes = archive.read("AndroidManifest.xml")
        with tempfile.NamedTemporaryFile(suffix=".apk") as temp:
            temp.write(payload)
            temp.flush()
            manifest_root = _parse_manifest(manifest_bytes, temp.name)

        manifest_summary = _inspect_manifest(manifest_root, findings)

        for info in infos:
            path = info.filename
            if info.is_dir() or info.file_size > MAX_SCANNED_FILE_BYTES:
                continue
            if not (path.endswith(".dex") or path.startswith(("assets/", "res/raw/", "lib/")) or path.endswith((".xml", ".json", ".properties"))):
                continue
            data = archive.read(path)
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(data):
                    secret_file_hits.setdefault(label, []).append(path)
            for label, needle in SUSPICIOUS_CODE:
                if needle in data:
                    code_signals.setdefault(label, []).append(path)

        for label, paths in sorted(secret_file_hits.items()):
            findings.append(_finding(
                "APK-SECRET-001", "Possible embedded credential or private key", "high", "low",
                "A static pattern resembling a credential was found in the package. The value is deliberately not returned or logged; this may be a false positive and requires secure review.",
                "Rotate any confirmed exposed credential, remove it from the client package, and move privileged secrets to a controlled backend.",
                paths, [f"pattern={label}", f"matches_in_files={len(paths)}"],
            ))
        for label, paths in sorted(code_signals.items()):
            if label == "webview-javascript":
                title, severity, desc, fix = (
                    "WebView JavaScript is enabled", "medium",
                    "Static code contains a WebView JavaScript-enabling call. Risk depends on loaded content, origin restrictions, and exposed bridges.",
                    "Restrict WebView navigation to trusted origins, validate loaded content, and disable JavaScript when not required.",
                )
            elif label == "webview-js-bridge":
                title, severity, desc, fix = (
                    "WebView JavaScript interface detected", "high",
                    "Static code contains an addJavascriptInterface call. Exposed methods and WebView content determine whether this creates a bridge risk.",
                    "Avoid JavaScript bridges for untrusted content; expose only minimal annotated methods and enforce strict origin/content controls.",
                )
            elif label == "trust-all-certificate":
                title, severity, desc, fix = (
                    "Custom certificate trust manager requires review", "high",
                    "Static code references X509TrustManager. This alone does not prove certificate validation is disabled.",
                    "Inspect implementations and ensure certificate chains are validated using platform trust anchors.",
                )
            elif label == "hostname-verifier":
                title, severity, desc, fix = (
                    "Permissive hostname verifier indicator", "high",
                    "Static code references a known permissive hostname-verifier constant.",
                    "Use the platform's default hostname verifier and never accept all hostnames.",
                )
            else:
                title, severity, desc, fix = (
                    "Weak cryptography indicator", "medium",
                    "Static code references a legacy or weak cryptographic algorithm.",
                    "Replace legacy algorithms with modern authenticated encryption and approved cryptographic primitives.",
                )
            findings.append(_finding(
                "APK-CODE-001", title, severity, "low", desc, fix, paths, [f"indicator={label}"],
            ))

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings.sort(key=lambda item: (severity_order.get(item["severity"], 9), item["rule_id"], item["title"]))
    checksum = hashlib.sha256(payload).hexdigest()
    return {
        "analyzer": "HunterAI APK Static Analyzer",
        "analyzer_version": "0.1.0",
        "analysis_mode": "static_only",
        "execution_performed": False,
        "filename": Path(filename).name[:128],
        "sha256": checksum,
        "size_bytes": len(payload),
        "manifest": manifest_summary,
        "archive": {
            "entry_count": len(file_names),
            "dex_files": sorted(dex_files),
            "native_libraries": sorted(name for name in file_names if name.startswith("lib/") and name.endswith(".so")),
        },
        "summary": {
            "finding_count": len(findings),
            "by_severity": {
                level: sum(1 for item in findings if item["severity"] == level)
                for level in ("critical", "high", "medium", "low", "informational")
            },
            "all_findings_unverified": True,
        },
        "findings": findings,
        "limitations": [
            "Static heuristics can produce false positives and false negatives.",
            "No APK installation, execution, dynamic instrumentation, or network traffic testing was performed.",
            "Native libraries and obfuscated code may require specialized reverse engineering.",
            "Dependency CVE matching and runtime behavior analysis are not included in this first version.",
            "A human reviewer must validate each signal before marking a vulnerability confirmed.",
        ],
    }

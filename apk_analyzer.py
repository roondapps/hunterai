"""Static, non-executing Android APK security analysis.

All findings are heuristic signals until a human validates them. APKs are never
installed, launched, or sent to a remote service by this module.
"""
from __future__ import annotations

import hashlib
import io
import re
import tempfile
import uuid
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
    cleartext_setting = _android_attr(app, "usesCleartextTraffic")
    if _bool_attr(cleartext_setting):
        findings.append(_finding(
            "APK-NET-001", "Cleartext network traffic is permitted", "high", "high",
            "The application manifest explicitly permits cleartext HTTP traffic.",
            "Disable cleartext traffic and use HTTPS with normal certificate validation. Add narrowly scoped exceptions only when essential.",
            ["AndroidManifest.xml"],
        ))
    elif cleartext_setting is None and 0 < target_sdk < 28:
        findings.append(_finding(
            "APK-NET-002", "Legacy target SDK may permit cleartext traffic by default", "high", "medium",
            f"The APK targets API level {target_sdk} and does not explicitly disable cleartext traffic. Older target SDK behavior may permit HTTP connections by default.",
            "Target a current Android API level and explicitly disable cleartext traffic unless a documented exception is required.",
            ["AndroidManifest.xml"], [f"targetSdkVersion={target_sdk}", "usesCleartextTraffic=not-declared"],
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
            has_intent_filter = node.find("intent-filter") is not None
            inferred_exported = (
                exported is None and has_intent_filter and target_sdk < 31
                and tag in {"activity", "activity-alias", "service", "receiver"}
            )
            provider_default_exported = exported is None and tag == "provider" and 0 < target_sdk <= 16
            is_exported = _bool_attr(exported) if exported is not None else (inferred_exported or provider_default_exported)
            if is_exported:
                components.append({
                    "type": tag, "name": name, "exported": True,
                    "permission_protected": bool(permission),
                    "exported_inferred": exported is None,
                })
                if not permission:
                    marker = " (inferred)" if exported is None else ""
                    unprotected_exported.append(f"{tag}:{name}{marker}")
    if unprotected_exported:
        findings.append(_finding(
            "APK-COMP-001", "Exported Android components lack an explicit permission", "high", "medium",
            "One or more components are exported without a component or application permission. External apps may be able to invoke them; exploitability depends on component behavior and platform rules.",
            "Set android:exported=false unless external access is required. For required exports, enforce signature-level permissions and validate all incoming intents and data.",
            ["AndroidManifest.xml"], unprotected_exported,
        ))

    deep_links = []
    custom_scheme_components = []
    unverified_web_link_components = []
    for tag in ("activity", "activity-alias"):
        for component in app.findall(tag):
            component_name = _android_attr(component, "name", "unnamed") or "unnamed"
            for intent_filter in component.findall("intent-filter"):
                actions = {
                    _android_attr(node, "name", "") or ""
                    for node in intent_filter.findall("action")
                }
                categories = {
                    _android_attr(node, "name", "") or ""
                    for node in intent_filter.findall("category")
                }
                if "android.intent.action.VIEW" not in actions or "android.intent.category.BROWSABLE" not in categories:
                    continue
                auto_verify = _bool_attr(_android_attr(intent_filter, "autoVerify"))
                data_entries = []
                for data_node in intent_filter.findall("data"):
                    entry = {}
                    for attr in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType"):
                        value = _android_attr(data_node, attr)
                        if value:
                            entry[attr] = value[:240]
                    if entry:
                        data_entries.append(entry)
                schemes = sorted({entry.get("scheme", "").lower() for entry in data_entries if entry.get("scheme")})
                hosts = sorted({entry.get("host", "").lower() for entry in data_entries if entry.get("host")})
                is_web_link = any(scheme in {"http", "https"} for scheme in schemes)
                is_custom_scheme = any(scheme not in {"http", "https"} for scheme in schemes)
                record = {
                    "component": component_name,
                    "schemes": schemes,
                    "hosts": hosts,
                    "auto_verify": auto_verify,
                    "data": data_entries,
                    "link_type": "web_and_custom" if is_web_link and is_custom_scheme else "web" if is_web_link else "custom" if is_custom_scheme else "unspecified",
                }
                deep_links.append(record)
                if is_custom_scheme:
                    custom_scheme_components.append(component_name)
                if is_web_link and not auto_verify:
                    unverified_web_link_components.append(component_name)

    if custom_scheme_components:
        findings.append(_finding(
            "APK-LINK-001", "Browsable custom URI schemes may be claimed by other applications", "medium", "low",
            "One or more exported browsable activities declare a non-HTTP URI scheme. Other installed applications may register the same scheme; sensitive deep-link actions could be exposed to interception or spoofing. The manifest alone does not prove sensitive actions or exploitability.",
            "Prefer verified HTTPS Android App Links for sensitive navigation. Validate all deep-link parameters and caller-independent authorization inside the app; do not treat a custom scheme as proof of caller identity.",
            ["AndroidManifest.xml"], sorted(set(custom_scheme_components)),
        ))
    if unverified_web_link_components:
        findings.append(_finding(
            "APK-LINK-002", "Browsable HTTP(S) links do not request automatic domain verification", "low", "low",
            "One or more browsable HTTP(S) intent filters do not set android:autoVerify=true. This may leave link handling dependent on user choice and does not establish a takeover or vulnerability.",
            "If the application is intended to own these web links, configure verified Android App Links, publish the matching Digital Asset Links statement, and validate all incoming URLs.",
            ["AndroidManifest.xml"], sorted(set(unverified_web_link_components)),
        ))

    return {
        "package": package,
        "target_sdk": target_sdk or None,
        "permissions": permissions,
        "exported_components": components,
        "deep_links": deep_links,
    }





def _parse_resource_xml(data: bytes) -> ET.Element | None:
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        try:
            from androguard.core.axml import AXMLPrinter
            decoded = AXMLPrinter(data).get_xml()
            if decoded:
                return ET.fromstring(decoded)
        except Exception:
            return None
    return None


def _inspect_network_security_resources(archive, infos, findings: list[dict[str, Any]]) -> list[str]:
    inspected: list[str] = []
    for info in infos:
        path = info.filename
        if not path.startswith("res/xml/") or not path.endswith(".xml") or info.file_size > 4 * 1024 * 1024:
            continue
        root = _parse_resource_xml(archive.read(path))
        if root is None:
            continue
        inspected.append(path)
        cleartext_domains = []
        user_ca_paths = []
        debug_override_paths = []
        for node in root.iter():
            if _bool_attr(node.attrib.get("cleartextTrafficPermitted")):
                domain_nodes = [child.text.strip() for child in node.findall("domain") if child.text and child.text.strip()]
                cleartext_domains.extend(domain_nodes or ["unspecified domain"])
            if node.tag == "certificates" and node.attrib.get("src", "").lower() == "user":
                user_ca_paths.append(path)
            if node.tag == "debug-overrides":
                debug_override_paths.append(path)
        if cleartext_domains:
            findings.append(_finding(
                "APK-NET-003", "Network Security Config permits cleartext traffic", "high", "high",
                "A packaged network security configuration explicitly permits cleartext traffic for one or more configurations.",
                "Disable cleartext traffic by default and remove domain exceptions unless they are strictly necessary and documented.",
                [path], [f"domains={','.join(sorted(set(cleartext_domains)))}"],
            ))
        if user_ca_paths:
            findings.append(_finding(
                "APK-NET-004", "Network Security Config trusts user-installed certificate authorities", "medium", "medium",
                "The application trusts user-installed certificate authorities in at least one network security configuration. This may allow locally installed interception certificates to be trusted.",
                "Trust user CAs only when required by a documented enterprise use case; prefer system trust anchors and apply certificate pinning only with a safe rotation strategy.",
                [path], ["certificate_source=user"],
            ))
        if debug_override_paths:
            findings.append(_finding(
                "APK-NET-005", "Network Security Config contains debug certificate overrides", "medium", "medium",
                "The package contains debug-overrides configuration. Confirm that the release artifact is not debuggable and that debug trust anchors cannot be used in production.",
                "Keep debug trust overrides limited to debug builds and verify release build variants and signing configuration.",
                [path],
            ))
    return inspected






def _extract_dex_signals(data: bytes) -> tuple[set[str], set[str]]:
    """Extract strings and referenced API signatures using Androguard when possible."""
    from androguard.core.dex import DEX

    dex = DEX(data)
    strings = {
        item.get_value()
        for item in dex.get_strings()
        if isinstance(item.get_value(), str)
    }
    references: set[str] = set()
    inspected_methods = 0
    for method in dex.get_methods():
        inspected_methods += 1
        if inspected_methods > 100_000:
            break
        code = method.get_code()
        if code is None:
            continue
        bytecode = code.get_bc()
        for instruction in bytecode.get_instructions():
            output = instruction.get_output()
            if output and any(token in output for token in (
                "Landroid/webkit/WebView;",
                "Landroid/webkit/WebSettings;",
                "Ljavax/net/ssl/",
                "Ljava/security/",
                "Landroid/app/PendingIntent;",
            )):
                references.add(output[:500])
    return strings, references


def _inspect_dex_security(data: bytes, path: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    if len(data) > 32 * 1024 * 1024:
        return {"parsed": False, "reason": "dex_file_over_limit", "string_count": 0, "reference_count": 0}
    try:
        strings, references = _extract_dex_signals(data)
    except Exception:
        return {"parsed": False, "reason": "dex_parser_unavailable_or_unsupported", "string_count": 0, "reference_count": 0}

    all_text = "\n".join(strings | references)
    rules = [
        (
            "APK-DEX-001", "WebView universal file URL access API referenced", "high",
            ("setAllowUniversalAccessFromFileURLs",),
            "DEX references an API that can grant file-loaded WebView content broad origin access. Actual risk depends on whether it is enabled and what content is loaded.",
            "Keep universal access from file URLs disabled; restrict WebView content to trusted origins and avoid mixing untrusted content with local files.",
        ),
        (
            "APK-DEX-002", "WebView file access API referenced", "medium",
            ("setAllowFileAccess",),
            "DEX references WebView file access configuration. This is not proof that access is enabled.",
            "Disable file access when unnecessary and validate all WebView navigation and local content boundaries.",
        ),
        (
            "APK-DEX-003", "WebView mixed-content configuration referenced", "medium",
            ("setMixedContentMode",),
            "DEX references WebView mixed-content configuration. Allowing insecure content in an HTTPS page can expose users to interception.",
            "Use the strictest mixed-content mode compatible with the application and avoid loading HTTP resources.",
        ),
        (
            "APK-DEX-004", "PendingIntent mutability configuration requires review", "low",
            ("PendingIntent", "FLAG_MUTABLE"),
            "DEX references mutable PendingIntent configuration. Mutability can be required for legitimate platform features but should be narrowly scoped.",
            "Prefer immutable PendingIntents and use mutable ones only when a documented platform integration requires it.",
        ),
    ]
    for rule_id, title, severity, tokens, description, remediation in rules:
        if all(token in all_text for token in tokens):
            findings.append(_finding(
                rule_id, title, severity, "low", description, remediation,
                [path], [f"api_indicator={','.join(tokens)}"],
            ))

    cleartext_urls = sorted({
        value[:240] for value in strings
        if value.lower().startswith("http://")
        and not value.lower().startswith(("http://localhost", "http://127.0.0.1", "http://10.0.2.2"))
    })
    if cleartext_urls:
        findings.append(_finding(
            "APK-DEX-005", "HTTP URL literals found in DEX strings", "medium", "low",
            "One or more HTTP URL literals were found in DEX string data. They may be test endpoints, documentation, or intentionally insecure services; actual network use is not proven.",
            "Review each endpoint and migrate production traffic to HTTPS. Confirm whether these strings are reachable in release code.",
            [path], [f"http_url_count={len(cleartext_urls)}"],
        ))

    return {
        "parsed": True,
        "reason": None,
        "string_count": len(strings),
        "reference_count": len(references),
        "http_url_literal_count": len(cleartext_urls),
    }


def _parse_java_properties(data: bytes) -> dict[str, str]:
    """Parse the small, UTF-8/Latin-1 subset used by Maven pom.properties."""
    result: dict[str, str] = {}
    try:
        content = data.decode("utf-8", errors="replace")
    except Exception:
        return result
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9_.-]{0,80})\s*[=:]\s*(.{1,240})$", line)
        if match:
            result[match.group(1)] = match.group(2).strip()
    return result


def _safe_component_value(value: str) -> bool:
    return bool(value) and len(value) <= 240 and not any(ord(char) < 32 for char in value)


def _build_apk_sbom(archive, infos: list[zipfile.ZipInfo], apk_sha256: str) -> dict[str, Any]:
    """Build a CycloneDX 1.5 inventory from dependency metadata actually present."""
    components: dict[str, dict[str, Any]] = {}
    evidence: dict[str, set[str]] = {}

    for info in infos:
        path = info.filename
        if info.is_dir() or info.file_size > 64 * 1024:
            continue

        if path.startswith("META-INF/maven/") and path.endswith("/pom.properties"):
            parts = path.split("/")
            if len(parts) < 5:
                continue
            props = _parse_java_properties(archive.read(path))
            group = props.get("groupId", "")
            artifact = props.get("artifactId", "")
            version = props.get("version", "")
            if not all(_safe_component_value(value) for value in (group, artifact, version)):
                continue
            purl = f"pkg:maven/{group}/{artifact}@{version}"
            components[purl] = {
                "type": "library",
                "name": artifact,
                "group": group,
                "version": version,
                "purl": purl,
                "bom-ref": purl,
                "scope": "required",
                "properties": [{"name": "hunterai:evidence", "value": path}],
            }
            evidence.setdefault(purl, set()).add(path)

        elif path.startswith("META-INF/") and path.endswith(".version"):
            raw = archive.read(path).decode("utf-8", errors="ignore").strip()
            name = Path(path).name[:-len(".version")]
            if not _safe_component_value(name) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,100}", raw):
                continue
            purl = f"pkg:generic/{name}@{raw}"
            components.setdefault(purl, {
                "type": "library",
                "name": name,
                "version": raw,
                "purl": purl,
                "bom-ref": purl,
                "scope": "required",
                "properties": [{"name": "hunterai:evidence", "value": path}],
            })
            evidence.setdefault(purl, set()).add(path)

    # Native libraries are inventoried as files, not guessed as named packages.
    for info in infos:
        path = info.filename
        if info.is_dir() or not path.startswith("lib/") or not path.endswith(".so"):
            continue
        name = Path(path).name
        bom_ref = f"urn:hunterai:apk-file:{hashlib.sha256(path.encode()).hexdigest()[:24]}"
        components[bom_ref] = {
            "type": "file",
            "name": name,
            "bom-ref": bom_ref,
            "scope": "required",
            "properties": [{"name": "hunterai:evidence", "value": path}],
        }

    ordered = [components[key] for key in sorted(components)]
    serial = uuid.UUID(bytes=bytes.fromhex(apk_sha256[:32]), version=5)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "RONDAPPS", "name": "HunterAI APK Static Analyzer", "version": "0.2.0"}],
            "properties": [{"name": "hunterai:apk-sha256", "value": apk_sha256}],
        },
        "components": ordered,
        "dependencies": [
            {"ref": item["bom-ref"], "dependsOn": []}
            for item in ordered
        ],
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
    dex_analysis: list[dict[str, Any]] = []
    dex_total_bytes = 0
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
        manifest_summary["network_security_xml"] = _inspect_network_security_resources(
            archive, infos, findings
        )
        apk_checksum = hashlib.sha256(payload).hexdigest()
        sbom = _build_apk_sbom(archive, infos, apk_checksum)

        for info in infos:
            path = info.filename
            if info.is_dir() or info.file_size > MAX_SCANNED_FILE_BYTES:
                continue
            if not (path.endswith(".dex") or path.startswith(("assets/", "res/raw/", "lib/")) or path.endswith((".xml", ".json", ".properties"))):
                continue
            data = archive.read(path)
            if re.fullmatch(r"classes(?:\d+)?\.dex", path) and dex_total_bytes + len(data) <= 64 * 1024 * 1024:
                dex_total_bytes += len(data)
                dex_analysis.append({
                    "file": path,
                    **_inspect_dex_security(data, path, findings),
                })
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
            "dex_analysis": dex_analysis,
            "dependency_inventory": {
                "component_count": len(sbom["components"]),
                "identified_components": len([item for item in sbom["components"] if item["type"] == "library"]),
                "native_library_files": len([item for item in sbom["components"] if item["type"] == "file"]),
                "versioned_components_only": True,
            },
        },
        "sbom": sbom,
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
            "The SBOM only includes dependency metadata embedded in the APK; dependencies without retained metadata may be missed.",
            "DEX code analysis depends on successful Androguard parsing; unsupported or obfuscated code can be missed.",
            "CVE matching is not performed by the offline SBOM inventory; use a trusted vulnerability database as a separate, reviewed step.",
            "A human reviewer must validate each signal before marking a vulnerability confirmed.",
        ],
    }

"""Bounded, non-executing source archive security analysis."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import stat
import zipfile
from collections import Counter
from pathlib import PurePosixPath
from typing import Any
from dependency_inventory import extract_dependencies

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 5000
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 1024 * 1024
MAX_DEPENDENCY_COMPONENTS = 2000

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".go", ".rs", ".php", ".rb", ".sh", ".bash", ".ps1",
    ".yaml", ".yml", ".json", ".properties", ".env", ".xml", ".sql", ".pem", ".key",
    ".toml", ".ini", ".conf", ".cfg", ".tf", ".hcl", ".txt", ".mod", ".gradle",
}
PLACEHOLDER_VALUES = {"example", "changeme", "change-me", "placeholder", "dummy", "your-api-key", "test-secret"}
DEPENDENCY_MANIFESTS = {"requirements.txt", "package.json", "package-lock.json", "pom.xml", "pom.properties", "go.mod", "cargo.lock", "poetry.lock", "pyproject.toml", "gemfile.lock", "composer.lock", "pipfile.lock", "gradle.lockfile"}

class SourceAnalysisError(ValueError):
    pass

def _finding(rule_id: str, title: str, severity: str, confidence: str,
             description: str, remediation: str, path: str, line: int,
             signal: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "verification_status": "unverified",
        "description": description,
        "remediation": remediation,
        "evidence": {"file": path, "line": line, "signal": signal[:180]},
    }

def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""

class _PythonSecurityVisitor(ast.NodeVisitor):
    def __init__(self, path: str, findings: list[dict[str, Any]]):
        self.path = path
        self.findings = findings

    def add(self, node: ast.AST, rule_id: str, title: str, severity: str,
            confidence: str, description: str, remediation: str, signal: str):
        self.findings.append(_finding(
            rule_id, title, severity, confidence, description, remediation,
            self.path, getattr(node, "lineno", 1), signal,
        ))

    def visit_Call(self, node: ast.Call):
        name = _call_name(node.func)
        short = name.rsplit(".", 1)[-1]

        if short in {"eval", "exec"}:
            self.add(
                node, "PY-DYNAMIC-001", "Dynamic code execution API used", "high", "high",
                "The code invokes eval/exec, which executes dynamically constructed code. Risk depends on whether untrusted input can influence the argument.",
                "Remove dynamic evaluation where possible. If required, accept only fixed, validated operations and never evaluate user-controlled strings.",
                name,
            )
        elif short == "compile":
            self.add(
                node, "PY-DYNAMIC-002", "Runtime code compilation API used", "medium", "medium",
                "The code compiles source text at runtime. Review whether untrusted data can reach the source argument.",
                "Avoid compiling dynamic input; use explicit parsers and allowlisted operations.",
                name,
            )

        if name.startswith("subprocess.") and short in {"run", "Popen", "call", "check_call", "check_output"}:
            shell_true = any(
                keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_true:
                self.add(
                    node, "PY-CMD-001", "Subprocess invoked with shell=True", "high", "high",
                    "Shell interpretation can turn untrusted command arguments into command injection. Exploitability depends on input flow.",
                    "Prefer argument arrays with shell=False. Validate executable and every argument against strict allowlists.",
                    name + "(shell=True)",
                )

        if name in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open"}:
            self.add(
                node, "PY-DESER-001", "Unsafe object deserialization API used", "high", "medium",
                "Native object deserialization can execute attacker-controlled behavior when data is untrusted.",
                "Do not deserialize untrusted data with pickle, marshal, or shelve. Use a schema-validated data format such as JSON.",
                name,
            )
        elif name == "yaml.load":
            safe_loader = any(
                keyword.arg == "Loader" and _call_name(keyword.value).endswith(("SafeLoader", "CSafeLoader"))
                for keyword in node.keywords
            )
            if not safe_loader:
                self.add(
                    node, "PY-DESER-002", "YAML loader requires safety review", "high", "medium",
                    "yaml.load without an explicitly safe loader may construct arbitrary Python objects, depending on the installed PyYAML version.",
                    "Use yaml.safe_load or an explicit SafeLoader and validate the resulting schema.",
                    name,
                )

        if name.startswith(("requests.", "httpx.")) and any(
            keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False
            for keyword in node.keywords
        ):
            self.add(
                node, "PY-TLS-001", "TLS certificate verification disabled", "high", "high",
                "The HTTP client call disables certificate verification, enabling interception by an untrusted endpoint.",
                "Keep certificate verification enabled and configure trusted CA certificates rather than disabling validation.",
                name + "(verify=False)",
            )

        if name == "ssl._create_unverified_context":
            self.add(
                node, "PY-TLS-002", "TLS verification bypass indicator", "medium", "medium",
                "The code references an API commonly used to suppress or bypass TLS validation.",
                "Review the surrounding transport configuration and retain normal certificate and hostname verification.",
                name,
            )

        if name in {"hashlib.md5", "hashlib.sha1"}:
            self.add(
                node, "PY-CRYPTO-001", "Legacy hash algorithm used", "medium", "medium",
                "MD5/SHA-1 are unsuitable for modern collision-resistant security uses. They may still be used for non-security checksums.",
                "Use SHA-256 or a modern password-hashing/KDF algorithm appropriate to the use case.",
                name,
            )

        if short == "execute" and node.args:
            query = node.args[0]
            if isinstance(query, (ast.JoinedStr, ast.BinOp)):
                self.add(
                    node, "PY-SQL-001", "SQL execution appears to use string construction", "high", "medium",
                    "A dynamically constructed query passed to execute may permit SQL injection if untrusted data is interpolated.",
                    "Use parameterized SQL placeholders and bind values separately. Never concatenate user-controlled data into SQL text.",
                    name,
                )
        self.generic_visit(node)

REGEX_RULES = [
    (
        "SRC-SECRET-001", "Possible hard-coded credential", "high", "low",
        re.compile(r"""(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\b\s*[:=]\s*['"]([^'"]{12,})['"]"""),
        "A string assignment resembles a credential. The value is deliberately not returned; placeholders and examples may cause false positives.",
        "Move secrets to a secret manager or protected runtime configuration, rotate confirmed exposed values, and remove them from repository history.",
    ),
    (
        "SRC-SECRET-002", "Private key material appears in source archive", "critical", "high",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "A private-key header was found in a source file. Key material is not copied into the report.",
        "Revoke and rotate the exposed key, remove it from the repository and its history, and use a managed secret store.",
    ),
    (
        "SRC-TLS-001", "TLS verification appears disabled", "high", "medium",
        re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
        "A source pattern disables TLS peer or certificate verification.",
        "Restore certificate and hostname verification. Configure trusted CA bundles for private services.",
    ),
    (
        "SRC-CMD-001", "Shell command execution API detected", "high", "low",
        re.compile(r"(?i)(?:child_process\s*\.\s*exec\s*\(|Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|shell_exec\s*\(|passthru\s*\()"),
        "A shell execution API is present. This is not proof of command injection without an untrusted input path.",
        "Prefer fixed executables and argument arrays, validate all arguments, and avoid shell interpretation of user input.",
    ),
    (
        "SRC-WEBVIEW-001", "Android WebView JavaScript bridge detected", "high", "medium",
        re.compile(r"addJavascriptInterface\s*\("),
        "A WebView JavaScript interface is present. Risk depends on exposed methods and whether untrusted content can load.",
        "Expose only minimal annotated methods, restrict navigation to trusted origins, and avoid bridges for untrusted content.",
    ),
    (
        "SRC-WEBVIEW-002", "Android WebView JavaScript enabled", "medium", "low",
        re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)"),
        "WebView JavaScript is enabled. This is common but increases risk when untrusted content is rendered.",
        "Disable JavaScript unless required and restrict WebView content to trusted origins.",
    ),
    (
        "SRC-XSS-001", "Unsafe HTML insertion API detected", "medium", "low",
        re.compile(r"(?i)(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=)"),
        "The source uses an HTML insertion API that can create DOM XSS if untrusted data reaches it.",
        "Use safe text APIs or context-aware sanitization and validate the provenance of inserted content.",
    ),
    (
        "SRC-CRYPTO-001", "Legacy cryptographic algorithm reference", "medium", "low",
        re.compile(r"(?i)(?:MD5|SHA-1|DES/CBC|RC4)"),
        "A legacy cryptographic algorithm name appears in source. It may be documentation or a non-security use.",
        "Use modern cryptographic primitives appropriate to the task and avoid legacy algorithms for security decisions.",
    ),
    (
        "SRC-PHP-DESER-001", "PHP unserialize usage detected", "medium", "low",
        re.compile(r"\bunserialize\s*\("),
        "PHP unserialize can be dangerous when applied to attacker-controlled data because object deserialization may invoke magic methods.",
        "Use JSON for untrusted data or strictly validate trusted serialized data and disable class instantiation where possible.",
    ),
]

def _python_ast_findings(text: str, path: str, findings: list[dict[str, Any]]) -> bool:
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError):
        return False
    _PythonSecurityVisitor(path, findings).visit(tree)
    return True

def _scan_text_file(path: str, data: bytes, findings: list[dict[str, Any]]) -> tuple[bool, str, bool]:
    if b"\x00" in data:
        return False, "binary", False
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False, "non_utf8", False
    extension = PurePosixPath(path).suffix.lower()
    ast_parsed = True
    if extension == ".py":
        ast_parsed = _python_ast_findings(text, path, findings)

    lines = text.splitlines()
    seen: set[tuple[str, int]] = set()
    for rule_id, title, severity, confidence, pattern, description, remediation in REGEX_RULES:
        for line_number, line in enumerate(lines, start=1):
            match = pattern.search(line)
            if not match:
                continue
            if rule_id == "SRC-SECRET-001":
                value = (match.group(1) or "").strip().lower()
                if value in PLACEHOLDER_VALUES or any(token in value for token in ("example", "placeholder", "your-key", "replace-me")):
                    continue
            key = (rule_id, line_number)
            if key in seen:
                continue
            seen.add(key)
            signal = "credential-like assignment" if rule_id.startswith("SRC-SECRET") else pattern.pattern[:120]
            findings.append(_finding(rule_id, title, severity, confidence, description, remediation, path, line_number, signal))
    suffix = PurePosixPath(path).suffix.lower()
    sensitive_config = PurePosixPath(path).name == ".env" or PurePosixPath(path).name.startswith(".env.")
    if (sensitive_config or suffix in {".pem", ".key"}) and not any(f["evidence"]["file"] == path and f["rule_id"].startswith("SRC-SECRET") for f in findings):
        findings.append(_finding(
            "SRC-SECRET-003", "Sensitive configuration or key file included in source archive", "medium", "low",
            "A .env, PEM, or key file is present in the source archive. The analyzer does not return its contents or any secret value.",
            "Keep production secrets and private keys out of source repositories. Use protected runtime configuration and rotate any confirmed exposed credential.",
            path, 1, "sensitive file extension",
        ))
    return True, extension, ast_parsed

def analyze_source_archive(payload: bytes, filename: str = "source.zip") -> dict[str, Any]:
    if not isinstance(payload, bytes) or not payload:
        raise SourceAnalysisError("Source archive is empty")
    if len(payload) > MAX_ARCHIVE_BYTES:
        raise SourceAnalysisError("Source archive exceeds the 50 MiB limit")
    if not zipfile.is_zipfile(io.BytesIO(payload)):
        raise SourceAnalysisError("Upload must be a valid ZIP source archive")

    findings: list[dict[str, Any]] = []
    scanned_files = 0
    skipped_files = 0
    python_ast_parse_errors = 0
    total_uncompressed = 0
    languages: Counter[str] = Counter()
    dependency_components: dict[str, dict[str, Any]] = {}
    names: list[str] = []
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise SourceAnalysisError("Source archive contains too many entries")
        for info in infos:
            path = info.filename
            if info.is_dir():
                continue
            normalized = PurePosixPath(path)
            if normalized.is_absolute() or ".." in normalized.parts or "\\" in path or len(path) > 512:
                raise SourceAnalysisError("Source archive contains an unsafe path")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise SourceAnalysisError("Source archive contains a symbolic link")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                raise SourceAnalysisError("Source archive expands beyond the 200 MiB limit")
            if any(part.lower() in {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"} for part in normalized.parts):
                skipped_files += 1
                continue
            if normalized.suffix.lower() not in SUPPORTED_EXTENSIONS and normalized.name not in {".env", "Dockerfile"} and normalized.name.lower() not in DEPENDENCY_MANIFESTS and not normalized.name.startswith(".env."):
                skipped_files += 1
                continue
            if info.file_size > MAX_SOURCE_FILE_BYTES:
                skipped_files += 1
                continue
            try:
                data = archive.read(info)
            except (RuntimeError, zipfile.BadZipFile, OSError, EOFError, NotImplementedError) as exc:
                raise SourceAnalysisError("A source archive entry could not be read") from exc
            for component in extract_dependencies(path, data):
                purl = component["purl"]
                existing = dependency_components.get(purl)
                if existing:
                    existing["evidence"] = sorted(set(existing.get("evidence", []) + component.get("evidence", [])))
                else:
                    dependency_components[purl] = component
            readable, extension, ast_parsed = _scan_text_file(path, data, findings)
            if not readable:
                skipped_files += 1
                continue
            scanned_files += 1
            if extension == ".py" and not ast_parsed:
                python_ast_parse_errors += 1
            names.append(path)
            language = {
                ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
                ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java",
                ".kt": "Kotlin", ".kts": "Kotlin", ".go": "Go", ".rs": "Rust", ".php": "PHP",
                ".rb": "Ruby", ".sql": "SQL", ".xml": "XML", ".yaml": "YAML", ".yml": "YAML",
                ".json": "JSON", ".properties": "Properties", ".env": "Environment", ".toml": "TOML", ".ini": "INI", ".conf": "Config", ".cfg": "Config", ".tf": "Terraform", ".hcl": "HCL", ".sh": "Shell", ".bash": "Shell", ".ps1": "PowerShell",
            }.get(extension, "Other")
            languages[language] += 1

    all_dependencies = [dependency_components[key] for key in sorted(dependency_components)]
    dependencies = all_dependencies[:MAX_DEPENDENCY_COMPONENTS]
    dependency_omitted = max(0, len(all_dependencies) - len(dependencies))
    ecosystem_counts = Counter(item.get("ecosystem", "Other") for item in dependencies)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": dependencies,
    }
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings.sort(key=lambda item: (severity_order.get(item["severity"], 9), item["evidence"]["file"], item["evidence"]["line"], item["rule_id"]))
    return {
        "analyzer": "HunterAI Source Code Auditor",
        "analyzer_version": "0.1.0",
        "analysis_mode": "static_only",
        "execution_performed": False,
        "filename": PurePosixPath(filename).name[:128],
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
        "files_scanned": scanned_files,
        "files_skipped": skipped_files,
        "python_ast_parse_errors": python_ast_parse_errors,
        "languages": dict(sorted(languages.items())),
        "sbom": sbom,
        "dependency_inventory": {
            "component_count": len(dependencies),
            "components_omitted": dependency_omitted,
            "versioned_components_only": True,
            "by_ecosystem": dict(sorted(ecosystem_counts.items())),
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
        "scanned_files": sorted(names)[:500],
        "limitations": [
            "Static pattern and AST analysis can produce false positives and false negatives.",
            "No source code is executed, built, installed, or sent to an external service.",
            "Dataflow, interprocedural analysis, framework semantics, and runtime configuration are not fully modeled.",
            "Native binaries, generated code, minified bundles, and obfuscated source may be missed.",
            "A human reviewer must validate each signal before marking a vulnerability confirmed.",
        ],
    }

"""Extract exact, version-pinned dependency metadata from common manifests."""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

_VERSION = re.compile(r"^[vV]?[0-9][0-9A-Za-z.+_-]*$")
_REQ = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([0-9A-Za-z.+!_-]+)\s*(?:;.*)?$")
_GRADLE = re.compile(r"""(?:implementation|api|runtimeOnly|compileOnly|testImplementation)\s*\(?\s*["']([^:"']+):([^:"']+):([^"']+)["']""")

def _safe_version(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    version = value.strip()
    if version.startswith("=="):
        version = version[2:].strip()
    if not _VERSION.fullmatch(version):
        return None
    return version

def _purl(ecosystem: str, name: str, version: str, group: str | None = None) -> str | None:
    name = name.strip()
    version = _safe_version(version) or ""
    if not name or not version:
        return None
    safe = "-._~+"
    if ecosystem == "Maven":
        if not group:
            return None
        path = quote(group.strip(), safe=".-_~") + "/" + quote(name, safe=safe)
        prefix = "pkg:maven/"
    elif ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            namespace, package = name.split("/", 1)
            path = quote(namespace, safe="-._~") + "/" + quote(package, safe=safe)
        else:
            path = quote(name, safe=safe)
        prefix = "pkg:npm/"
    elif ecosystem == "Go":
        path = "/".join(quote(part, safe="-._~") for part in name.split("/"))
        prefix = "pkg:golang/"
    elif ecosystem == "PyPI":
        path = quote(re.sub(r"[-_.]+", "-", name).lower(), safe=safe)
        prefix = "pkg:pypi/"
    elif ecosystem == "crates.io":
        path = quote(name.lower(), safe=safe)
        prefix = "pkg:cargo/"
    elif ecosystem == "RubyGems":
        path = quote(name, safe=safe)
        prefix = "pkg:gem/"
    elif ecosystem == "Packagist":
        parts = name.split("/", 1)
        if len(parts) != 2:
            return None
        path = quote(parts[0], safe=safe) + "/" + quote(parts[1], safe=safe)
        prefix = "pkg:composer/"
    else:
        return None
    return f"{prefix}{path}@{quote(version, safe=safe)}"

def _component(ecosystem: str, name: str, version: Any, evidence: str, group: str | None = None) -> dict[str, Any] | None:
    safe_version = _safe_version(version)
    if not safe_version:
        return None
    purl = _purl(ecosystem, name, safe_version, group)
    if not purl:
        return None
    result: dict[str, Any] = {
        "type": "library",
        "name": name,
        "version": safe_version,
        "ecosystem": ecosystem,
        "purl": purl,
        "bom-ref": purl,
        "scope": "required",
        "evidence": [evidence],
    }
    if group:
        result["group"] = group
    return result

def _requirements(text: str, evidence: str) -> list[dict[str, Any]]:
    result = []
    for line in text.splitlines():
        match = _REQ.match(line.split("#", 1)[0])
        if match:
            item = _component("PyPI", match.group(1), match.group(2), evidence)
            if item:
                result.append(item)
    return result

def _json_dependencies(path: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    if path.endswith("package.json"):
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            values = data.get(section, {})
            if isinstance(values, dict):
                for name, version in values.items():
                    item = _component("npm", str(name), version, path)
                    if item:
                        result.append(item)
    elif path.endswith("package-lock.json"):
        packages = data.get("packages", {})
        if isinstance(packages, dict):
            for package_path, metadata in packages.items():
                if not package_path.startswith("node_modules/") or not isinstance(metadata, dict):
                    continue
                name = metadata.get("name")
                if not name:
                    name = package_path[len("node_modules/"):]
                item = _component("npm", str(name), metadata.get("version"), path)
                if item:
                    result.append(item)
    elif path.endswith("composer.lock"):
        for section in ("packages", "packages-dev"):
            for package in data.get(section, []) if isinstance(data.get(section, []), list) else []:
                if isinstance(package, dict):
                    item = _component("Packagist", str(package.get("name", "")), package.get("version"), path)
                    if item:
                        result.append(item)
    elif path.endswith("Pipfile.lock"):
        for section in ("default", "develop"):
            packages = data.get(section, {})
            if isinstance(packages, dict):
                for name, metadata in packages.items():
                    version = metadata.get("version") if isinstance(metadata, dict) else metadata
                    item = _component("PyPI", str(name), version, path)
                    if item:
                        result.append(item)
    return result

def _toml_dependencies(path: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    if path.endswith("Cargo.lock"):
        for package in data.get("package", []):
            if isinstance(package, dict):
                item = _component("crates.io", str(package.get("name", "")), package.get("version"), path)
                if item:
                    result.append(item)
    elif path.endswith("poetry.lock"):
        for package in data.get("package", []):
            if isinstance(package, dict):
                item = _component("PyPI", str(package.get("name", "")), package.get("version"), path)
                if item:
                    result.append(item)
    elif path.endswith("pyproject.toml"):
        project = data.get("project", {})
        for requirement in project.get("dependencies", []) if isinstance(project, dict) else []:
            if isinstance(requirement, str):
                result.extend(_requirements(requirement, path))
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry, dict):
            for name, version in poetry.items():
                if name.lower() == "python":
                    continue
                item = _component("PyPI", str(name), version, path)
                if item:
                    result.append(item)
    return result

def _xml_dependencies(path: str, raw: bytes) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    result = []
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        values = {}
        for child in node:
            values[child.tag.rsplit("}", 1)[-1]] = (child.text or "").strip()
        item = _component("Maven", values.get("artifactId", ""), values.get("version"), path, values.get("groupId"))
        if item:
            result.append(item)
    return result

def _pom_properties(path: str, text: str) -> list[dict[str, Any]]:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    item = _component("Maven", values.get("artifactId", ""), values.get("version"), path, values.get("groupId"))
    return [item] if item else []

def _go_mod(path: str, text: str) -> list[dict[str, Any]]:
    result = []
    for line in text.splitlines():
        line = line.split("//", 1)[0].strip().strip("()")
        parts = line.split()
        if parts and parts[0] == "require":
            parts = parts[1:]
        if len(parts) >= 2 and parts[0] not in {"module", "go", "toolchain", "replace", "exclude", "retract"}:
            item = _component("Go", parts[0], parts[1], path)
            if item:
                result.append(item)
    return result

def _gemfile_lock(path: str, text: str) -> list[dict[str, Any]]:
    result = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = re.match(r"^\s{4}([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
            if match:
                item = _component("RubyGems", match.group(1), match.group(2), path)
                if item:
                    result.append(item)
    return result

def _gradle_lock(path: str, text: str) -> list[dict[str, Any]]:
    result = []
    for line in text.splitlines():
        match = re.match(r"^\s*([^:#]+):([^:#]+):([^=,\s]+)=", line)
        if match:
            item = _component("Maven", match.group(2), match.group(3), path, match.group(1))
            if item:
                result.append(item)
    return result

def extract_dependencies(path: str, raw: bytes) -> list[dict[str, Any]]:
    name = PurePosixPath(path).name
    lower = name.lower()
    result: list[dict[str, Any]] = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return result

    if lower == "requirements.txt":
        result.extend(_requirements(text, path))
    elif lower in {"package.json", "package-lock.json", "composer.lock", "pipfile.lock"}:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                result.extend(_json_dependencies(lower, parsed))
        except ValueError:
            pass
    elif lower in {"cargo.lock", "poetry.lock", "pyproject.toml"}:
        try:
            parsed = tomllib.loads(text)
            result.extend(_toml_dependencies(lower, parsed))
        except (tomllib.TOMLDecodeError, ValueError):
            pass
    elif lower == "pom.xml":
        result.extend(_xml_dependencies(path, raw))
    elif lower.endswith("pom.properties"):
        result.extend(_pom_properties(path, text))
    elif lower == "go.mod":
        result.extend(_go_mod(path, text))
    elif lower == "gemfile.lock":
        result.extend(_gemfile_lock(path, text))
    elif lower == "gradle.lockfile":
        result.extend(_gradle_lock(path, text))

    if lower.endswith((".gradle", ".gradle.kts")):
        for match in _GRADLE.finditer(text):
            item = _component("Maven", match.group(2), match.group(3), path, match.group(1))
            if item:
                result.append(item)
    return result

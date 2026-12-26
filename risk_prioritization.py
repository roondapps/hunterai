"""Deterministic, explainable risk triage and conservative finding correlation.

This module never confirms vulnerabilities. Scores are triage signals only and
human verification state is reported separately from technical severity.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from typing import Any

SEVERITY_FLOORS = {
    "informational": 0.5,
    "low": 2.5,
    "medium": 5.5,
    "high": 8.0,
    "critical": 9.5,
    "unverified": 0.0,
}
PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "excluded": 5}
CONFIDENCE = {
    "confirmed": "human_confirmed",
    "needs_review": "review_required",
    "unverified": "unverified",
    "false_positive": "human_marked_false_positive",
}


def _cvss(value: Any) -> float:
    try:
        score = float(value or 0)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return 0.0
    return score


def _priority(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 1.0:
        return "low"
    return "informational"


def _normalized_title(value: Any) -> str:
    return " ".join(re.findall(r"[\w]+", str(value or "").casefold(), flags=re.UNICODE))


def summarize_findings(findings: list[dict]) -> dict:
    """Return triage priorities and exact-title duplicate groups without mutating data."""
    prioritized = []
    duplicate_groups: dict[tuple[int, str], list[int]] = defaultdict(list)

    for raw in findings:
        item = dict(raw)
        severity = str(item.get("severity") or "unverified").strip().lower()
        floor = SEVERITY_FLOORS.get(severity, 0.0)
        cvss = _cvss(item.get("cvss_score"))
        score = round(max(floor, cvss), 1)
        verification = str(item.get("verification_status") or "unverified").strip().lower()
        priority = "excluded" if verification == "false_positive" else _priority(score)
        result = {
            "finding_id": item.get("id"),
            "program_id": item.get("program_id"),
            "title": item.get("title") or "",
            "severity": severity,
            "cvss_score": cvss,
            "triage_score": score,
            "priority": priority,
            "verification_status": verification,
            "confidence": CONFIDENCE.get(verification, "unverified"),
            "human_verification_required": verification != "confirmed",
            "scoring_basis": "max(severity baseline, valid CVSS score); verification is shown separately",
        }
        prioritized.append(result)

        normalized = _normalized_title(item.get("title"))
        program_id = item.get("program_id")
        if normalized and program_id is not None and item.get("id") is not None:
            duplicate_groups[(int(program_id), normalized)].append(int(item["id"]))

    prioritized.sort(key=lambda row: (
        PRIORITY_ORDER.get(row["priority"], 5),
        -row["triage_score"],
        row["finding_id"] if isinstance(row["finding_id"], int) else 0,
    ))

    correlations = []
    for (program_id, normalized), ids in sorted(duplicate_groups.items()):
        if len(ids) < 2:
            continue
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        correlations.append({
            "correlation_id": f"p{program_id}-title-{digest}",
            "program_id": program_id,
            "finding_ids": sorted(ids),
            "finding_count": len(ids),
            "basis": "exact_normalized_title_match",
            "confidence": "low",
            "review_required": True,
            "notice": "Potential duplicate only; records are not merged and shared title does not prove a shared root cause.",
        })

    counts = Counter(row["priority"] for row in prioritized)
    verification_counts = Counter(row["verification_status"] for row in prioritized)
    return {
        "total": len(prioritized),
        "priorities": {key: counts.get(key, 0) for key in ("critical", "high", "medium", "low", "informational", "excluded")},
        "verification": dict(sorted(verification_counts.items())),
        "findings": prioritized,
        "correlations": correlations,
        "method": {
            "name": "deterministic_triage_v1",
            "external_services_used": False,
            "records_modified": False,
            "severity_is_not_confirmation": True,
        },
    }

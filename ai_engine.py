
import json

def local_analyze(program):
    in_scope = json.loads(program["in_scope"])
    out_scope = json.loads(program["out_scope"])

    warnings = []

    if not program["authorization_confirmed"]:
        warnings.append(
            "Authorization has not been confirmed."
        )

    if not in_scope:
        warnings.append("No in-scope assets found.")

    if not out_scope:
        warnings.append("Out-of-scope rules are missing.")

    return {
        "engine": "HunterAI Local Engine",
        "mode": "local_rules",
        "program": program["name"],
        "platform": program["platform"],
        "asset_summary": {
            "in_scope": in_scope,
            "out_of_scope": out_scope
        },
        "warnings": warnings,
        "recommendations": [
            "Read the complete official program policy.",
            "Verify each asset against the official scope.",
            "Check testing restrictions and rate limits.",
            "Do not test assets without explicit authorization.",
            "Require human approval before testing."
        ],
        "human_verification_required": True,
        "testing_enabled": False
    }


import json

def analyze_program(program):
    in_scope = json.loads(program["in_scope"])
    out_scope = json.loads(program["out_scope"])

    findings = []
    warnings = []

    if not in_scope:
        warnings.append("Program belum memiliki aset in-scope.")

    if not out_scope:
        warnings.append("Daftar out-of-scope belum tersedia.")

    if not program["authorization_confirmed"]:
        warnings.append(
            "Izin pengujian belum dikonfirmasi."
        )

    for asset in in_scope:
        findings.append({
            "asset": asset,
            "classification": "IN_SCOPE",
            "testing_allowed": False,
            "note": "Perlu verifikasi aturan dan izin terlebih dahulu."
        })

    for asset in out_scope:
        findings.append({
            "asset": asset,
            "classification": "OUT_OF_SCOPE",
            "testing_allowed": False,
            "note": "Dilarang diuji."
        })

    return {
        "program_name": program["name"],
        "platform": program["platform"],
        "authorization_confirmed": bool(
            program["authorization_confirmed"]
        ),
        "review_status": program["review_status"],
        "total_in_scope": len(in_scope),
        "total_out_of_scope": len(out_scope),
        "assets": findings,
        "warnings": warnings,
        "overall_status": (
            "REQUIRES_REVIEW"
            if warnings
            else "READY_FOR_MANUAL_REVIEW"
        )
    }

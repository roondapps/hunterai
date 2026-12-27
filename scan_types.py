"""Explicit, conservative execution plans for authorized scan jobs."""

SCAN_PLANS = {
    "passive_recon": {
        "description": "Passive certificate-transparency discovery; no target HTTP or port probes.",
        "passive_subdomains": True,
        "port_assessment": False,
        "crawl": False,
        "path_discovery": False,
        "headers": False,
        "reflection": False,
    },
    "web_headers": {
        "description": "One low-impact HTTP response-header request per exact in-scope target.",
        "passive_subdomains": False,
        "port_assessment": False,
        "crawl": False,
        "path_discovery": False,
        "headers": True,
        "reflection": False,
    },
    "full_authorized": {
        "description": "Full bounded research workflow for explicitly authorized in-scope assets.",
        "passive_subdomains": True,
        "port_assessment": True,
        "crawl": True,
        "path_discovery": True,
        "headers": True,
        "reflection": True,
    },
}

SUPPORTED_SCAN_TYPES = frozenset(SCAN_PLANS)


def get_scan_plan(scan_type: str) -> dict:
    """Return a copy of a supported execution plan; reject unknown modes."""
    if scan_type not in SCAN_PLANS:
        raise ValueError("Unsupported scan type")
    return dict(SCAN_PLANS[scan_type])

import pytest

from scan_types import SUPPORTED_SCAN_TYPES, get_scan_plan


def test_supported_scan_types_have_distinct_execution_plans():
    assert SUPPORTED_SCAN_TYPES == {"passive_recon", "web_headers", "full_authorized"}

    passive = get_scan_plan("passive_recon")
    assert passive["passive_subdomains"] is True
    assert not any(passive[key] for key in (
        "port_assessment", "crawl", "path_discovery", "headers", "reflection"
    ))

    headers = get_scan_plan("web_headers")
    assert headers["headers"] is True
    assert not any(headers[key] for key in (
        "passive_subdomains", "port_assessment", "crawl", "path_discovery", "reflection"
    ))

    full = get_scan_plan("full_authorized")
    assert all(full[key] for key in (
        "passive_subdomains", "port_assessment", "crawl",
        "path_discovery", "headers", "reflection"
    ))


def test_unknown_scan_type_is_rejected():
    with pytest.raises(ValueError, match="Unsupported"):
        get_scan_plan("arbitrary_command")


def test_scan_plan_is_returned_as_a_copy():
    plan = get_scan_plan("web_headers")
    plan["reflection"] = True
    assert get_scan_plan("web_headers")["reflection"] is False

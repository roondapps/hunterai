import pytest

from scope_policy import ScopePolicy


def test_exact_host_is_allowed():
    policy = ScopePolicy(["https://example.com"])
    assert policy.is_allowed_url("https://example.com/")
    assert policy.is_allowed_url("http://example.com/path")
    assert not policy.is_allowed_url("https://sub.example.com/")


def test_wildcard_allows_subdomains_but_not_apex():
    policy = ScopePolicy(["*.example.com"])
    assert policy.is_allowed_url("https://www.example.com/")
    assert policy.is_allowed_url("https://api.dev.example.com/")
    assert not policy.is_allowed_url("https://example.com/")


def test_out_of_scope_has_precedence_and_blocks_descendants():
    policy = ScopePolicy(["*.example.com"], ["https://admin.example.com"])
    assert policy.is_allowed_url("https://www.example.com/")
    assert not policy.is_allowed_url("https://admin.example.com/")
    assert not policy.is_allowed_url("https://x.admin.example.com/")


def test_explicit_port_is_enforced():
    policy = ScopePolicy(["https://example.com:8443"])
    assert policy.is_allowed_url("https://example.com:8443/")
    assert not policy.is_allowed_url("https://example.com/")
    assert not policy.is_allowed_url("https://example.com:9443/")


def test_unspecified_port_rejects_nonstandard_ports():
    assert not ScopePolicy(["example.com"]).is_allowed_url("https://example.com:8443/")


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "file:///etc/passwd",
    "https://user:pass@example.com/", "https://", "", "not a url",
])
def test_invalid_urls_are_rejected(url):
    assert not ScopePolicy(["example.com"]).is_allowed_url(url)


@pytest.mark.parametrize("host", [
    "-example.com", "example-.com", "example..com",
    "exa_mple.com", "example.com..", "a" * 64 + ".com",
])
def test_malformed_dns_hosts_are_rejected_in_scope_and_targets(host):
    assert not ScopePolicy([host]).is_allowed_url(f"https://{host}/")
    assert not ScopePolicy(["example.com"]).is_allowed_url(f"https://{host}/")


def test_unicode_hostname_is_normalized_to_idna():
    policy = ScopePolicy(["bücher.example"])
    assert policy.is_allowed_url("https://xn--bcher-kva.example/")


def test_ip_literal_scope_is_supported():
    policy = ScopePolicy(["https://192.0.2.10"])
    assert policy.is_allowed_url("https://192.0.2.10/")


def test_invalid_scope_entry_fails_closed():
    policy = ScopePolicy(["example.com", "not a valid scope"])
    assert not policy.is_allowed_url("https://example.com/")
    policy = ScopePolicy(["example.com"], ["bad out-of-scope entry"])
    assert not policy.is_allowed_url("https://example.com/")


def test_empty_or_invalid_scope_fails_closed():
    assert not ScopePolicy([]).is_allowed_url("https://example.com")
    assert not ScopePolicy(["javascript:alert(1)"]).is_allowed_url("https://example.com")


def test_filter_urls_preserves_order_and_deduplicates():
    policy = ScopePolicy(["example.com"])
    assert policy.filter_urls([
        "https://example.com/a", "https://outside.test/",
        "https://example.com/a", "https://example.com/b",
    ]) == ["https://example.com/a", "https://example.com/b"]

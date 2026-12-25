import pytest

from api_security import authorize_api_request, is_loopback_client


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_detection(host):
    if host == "localhost":
        assert is_loopback_client(host) is False
    else:
        assert is_loopback_client(host) is True


def test_remote_access_fails_closed_without_token():
    allowed, status, _ = authorize_api_request(None, None, "192.0.2.10")
    assert allowed is False
    assert status == 503


def test_loopback_is_allowed_without_token_for_local_development():
    allowed, status, _ = authorize_api_request("", None, "127.0.0.1")
    assert allowed is True
    assert status == 200


def test_configured_token_is_required_even_on_loopback():
    allowed, status, _ = authorize_api_request("secret-token", None, "127.0.0.1")
    assert allowed is False
    assert status == 401


def test_valid_configured_token_is_accepted():
    allowed, status, _ = authorize_api_request("secret-token", "secret-token", "192.0.2.10")
    assert allowed is True
    assert status == 200


def test_invalid_token_is_rejected():
    allowed, status, _ = authorize_api_request("secret-token", "wrong", "127.0.0.1")
    assert allowed is False
    assert status == 401


def test_unknown_client_address_fails_closed():
    assert is_loopback_client(None) is False
    allowed, status, _ = authorize_api_request(None, None, None)
    assert allowed is False
    assert status == 503

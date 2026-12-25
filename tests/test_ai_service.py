import json

import pytest

import ai_service
import provider_manager


def test_local_chat_does_not_require_api_key(monkeypatch):
    monkeypatch.setattr(ai_service, "refresh_config", lambda: None)
    monkeypatch.setenv("AI_PROVIDER", "local")
    monkeypatch.delenv("AI_API_KEY", raising=False)
    result = ai_service.chat_with_provider("Apa fungsi scope?")
    assert result["provider"] == "local"
    assert result["generative_model"] is False
    assert "bukan" not in result["reply"].lower() or "generatif" in result["reply"].lower()


def test_local_finding_never_invents_cvss(monkeypatch):
    monkeypatch.setattr(ai_service, "refresh_config", lambda: None)
    monkeypatch.setenv("AI_PROVIDER", "local")
    result = ai_service.analyze_finding_with_provider({
        "title": "Scanner signal",
        "description": "Unverified output",
    })
    assert result["cvss_score"] is None
    assert result["is_false_positive"] is None
    assert result["human_verification_required"] is True


def test_unknown_provider_fails_closed(monkeypatch):
    monkeypatch.setattr(ai_service, "refresh_config", lambda: None)
    monkeypatch.setenv("AI_PROVIDER", "unknown")
    with pytest.raises(ai_service.AIServiceError):
        ai_service.chat_with_provider("test")


def test_external_provider_failure_does_not_expose_exception(monkeypatch):
    monkeypatch.setattr(ai_service, "refresh_config", lambda: None)
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setenv("AI_MODEL", "model-x")
    monkeypatch.setattr(
        ai_service, "get_ai_client",
        lambda: (_ for _ in ()).throw(RuntimeError("secret=super-secret"))
    )
    with pytest.raises(ai_service.AIServiceError) as exc:
        ai_service.chat_with_provider("test")
    assert "super-secret" not in str(exc.value)


def test_external_finding_json_is_validated(monkeypatch):
    monkeypatch.setattr(ai_service, "_provider", lambda: "openai")
    monkeypatch.setattr(ai_service, "_external_completion", lambda *args, **kwargs: json.dumps({
        "cvss_score": 11,
        "impact": "impact",
        "remediation": "fix",
        "is_false_positive": False,
    }))
    with pytest.raises(ai_service.AIServiceError):
        ai_service.analyze_finding_with_provider({"title": "test"})


def test_provider_config_rejects_invalid_base_url(tmp_path, monkeypatch):
    monkeypatch.setattr(provider_manager, "ENV_PATH", tmp_path / ".env")
    with pytest.raises(ValueError):
        provider_manager.save_provider_config(
            "openai_compatible", "key", "model", "javascript:alert(1)"
        )


def test_local_provider_is_ready_without_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(provider_manager, "ENV_PATH", tmp_path / ".env")
    status = provider_manager.save_provider_config("local")
    assert status["ready"] is True
    assert status["api_key_configured"] is False

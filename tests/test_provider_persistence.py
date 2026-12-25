import os

import provider_manager


def test_runtime_provider_config_persists_to_configured_volume(tmp_path, monkeypatch):
    config_path = tmp_path / "persistent" / ".env"
    monkeypatch.setattr(provider_manager, "ENV_PATH", config_path)
    for key in ("AI_PROVIDER", "AI_API_KEY", "AI_MODEL", "AI_BASE_URL"):
        monkeypatch.delenv(key, raising=False)

    status = provider_manager.save_provider_config(
        "openai_compatible",
        "test-secret-key",
        "test-model",
        "https://api.example.test/v1",
    )

    assert status["ready"] is True
    assert config_path.is_file()
    assert "AI_API_KEY='test-secret-key'" in config_path.read_text()
    if os.name == "posix":
        assert config_path.stat().st_mode & 0o777 == 0o600

    for key in ("AI_PROVIDER", "AI_API_KEY", "AI_MODEL", "AI_BASE_URL"):
        monkeypatch.delenv(key, raising=False)
    provider_manager.refresh_config()
    assert os.environ["AI_PROVIDER"] == "openai_compatible"
    assert os.environ["AI_API_KEY"] == "test-secret-key"
    assert os.environ["AI_MODEL"] == "test-model"
    assert os.environ["AI_BASE_URL"] == "https://api.example.test/v1"

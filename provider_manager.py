import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv, set_key

ENV_PATH = Path(
    os.getenv("HUNTERAI_ENV_PATH", str(Path(__file__).parent / ".env"))
).expanduser()

PROVIDERS = {
    "local": {
        "name": "HunterAI Local",
        "type": "local",
        "description": "Rule-based local analysis; no generative model or API key required"
    },
    "openai": {
        "name": "OpenAI",
        "type": "external",
        "description": "OpenAI API"
    },
    "openai_compatible": {
        "name": "OpenAI Compatible",
        "type": "external",
        "description": "Compatible third-party AI APIs"
    }
}


def refresh_config():
    load_dotenv(ENV_PATH, override=True)


def list_providers():
    return [{"id": key, **value} for key, value in PROVIDERS.items()]


def _valid_base_url(value: str) -> bool:
    try:
        parsed = urlsplit(value.strip())
        return (
            parsed.scheme in {"https", "http"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        return False


def get_provider_status():
    refresh_config()
    provider = os.getenv("AI_PROVIDER", "local").strip().lower()
    api_key = os.getenv("AI_API_KEY", "").strip()
    model = os.getenv("AI_MODEL", "").strip()
    base_url = os.getenv("AI_BASE_URL", "").strip()
    supported = provider in PROVIDERS
    ready = supported and (
        provider == "local"
        or (
            bool(api_key and model)
            and (provider == "openai" or _valid_base_url(base_url))
        )
    )
    return {
        "provider": provider,
        "provider_name": PROVIDERS[provider]["name"] if supported else "Unknown",
        "supported": supported,
        "api_key_configured": bool(api_key),
        "model_configured": bool(model),
        "base_url_configured": bool(base_url),
        "ready": ready,
        "secret_exposed": False,
    }


def save_provider_config(provider, api_key="", model="", base_url=""):
    provider = provider.strip().lower()
    api_key = api_key.strip()
    model = model.strip()
    base_url = base_url.strip()

    if provider not in PROVIDERS:
        raise ValueError("Provider tidak dikenal")
    if provider != "local":
        if not api_key:
            raise ValueError("API Key wajib diisi")
        if not model:
            raise ValueError("Model wajib diisi")
        if provider == "openai_compatible" and not _valid_base_url(base_url):
            raise ValueError("Base URL harus berupa URL HTTP/HTTPS yang valid")
        if provider == "openai" and base_url and not _valid_base_url(base_url):
            raise ValueError("Base URL harus berupa URL HTTP/HTTPS yang valid")

    values = {
        "AI_PROVIDER": provider,
        "AI_API_KEY": api_key if provider != "local" else "",
        "AI_MODEL": model if provider != "local" else "",
        "AI_BASE_URL": base_url if provider != "local" else "",
    }
    ENV_PATH.parent.mkdir(parents=True, exist_ok=True)
    ENV_PATH.touch(exist_ok=True)
    for key, value in values.items():
        set_key(str(ENV_PATH), key, value, quote_mode="always")
    try:
        os.chmod(ENV_PATH, 0o600)
    except OSError:
        # On platforms without POSIX file permissions, retain normal operation.
        pass
    refresh_config()
    return get_provider_status()

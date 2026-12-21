
import os
from pathlib import Path
from dotenv import load_dotenv, set_key

ENV_PATH = Path(__file__).parent / ".env"

PROVIDERS = {
    "local": {
        "name": "HunterAI Local",
        "type": "local",
        "description": "Local rules and analysis engine"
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
    return [
        {"id": provider_id, **details}
        for provider_id, details in PROVIDERS.items()
    ]


def get_provider_status():
    refresh_config()

    provider = os.getenv("AI_PROVIDER", "local").strip()
    api_key = os.getenv("AI_API_KEY", "").strip()
    model = os.getenv("AI_MODEL", "").strip()
    base_url = os.getenv("AI_BASE_URL", "").strip()

    supported = provider in PROVIDERS

    if provider == "local":
        ready = True
    else:
        ready = bool(
            supported
            and api_key
            and model
            and (
                provider == "openai"
                or base_url
            )
        )

    return {
        "provider": provider,
        "provider_name": (
            PROVIDERS[provider]["name"]
            if supported else "Unknown"
        ),
        "supported": supported,
        "api_key_configured": bool(api_key),
        "model_configured": bool(model),
        "base_url_configured": bool(base_url),
        "ready": ready,
        "secret_exposed": False
    }


def save_provider_config(
    provider,
    api_key="",
    model="",
    base_url=""
):
    if provider not in PROVIDERS:
        raise ValueError("Provider tidak dikenal")

    if provider != "local":
        if not api_key.strip():
            raise ValueError("API Key wajib diisi")

        if not model.strip():
            raise ValueError("Model wajib diisi")

        if provider == "openai_compatible" and not base_url.strip():
            raise ValueError("Base URL wajib diisi")

    values = {
        "AI_PROVIDER": provider,
        "AI_API_KEY": api_key.strip(),
        "AI_MODEL": model.strip(),
        "AI_BASE_URL": base_url.strip()
    }

    for key, value in values.items():
        set_key(
            str(ENV_PATH),
            key,
            value,
            quote_mode="always"
        )

    refresh_config()

    return get_provider_status()


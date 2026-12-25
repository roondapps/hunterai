import os

from dotenv import load_dotenv
from openai import OpenAI

from provider_manager import refresh_config


def get_ai_client():
    refresh_config()
    provider = os.getenv("AI_PROVIDER", "local").strip().lower()
    if provider == "local":
        raise ValueError("Mode lokal tidak menggunakan klien API eksternal")
    if provider not in {"openai", "openai_compatible"}:
        raise ValueError("Provider AI tidak dikenal")

    api_key = os.getenv("AI_API_KEY", "").strip()
    model = os.getenv("AI_MODEL", "").strip()
    base_url = os.getenv("AI_BASE_URL", "").strip()
    if not api_key or not model:
        raise ValueError("API key dan model AI wajib dikonfigurasi")
    if provider == "openai_compatible" and not base_url:
        raise ValueError("Base URL wajib dikonfigurasi untuk provider kompatibel")

    config = {"api_key": api_key, "timeout": 30.0, "max_retries": 1}
    if base_url:
        config["base_url"] = base_url
    return OpenAI(**config)


def analyze_with_api(program, local_result):
    import json

    model = os.getenv("AI_MODEL", "").strip()
    client = get_ai_client()
    system_prompt = """You are HunterAI, a defensive cybersecurity research assistant.
Use Indonesian unless requested otherwise. Never assume authorization, perform active
testing, or claim a vulnerability is confirmed without evidence. Require human review."""
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(
                {"program": program, "local_analysis": local_result},
                ensure_ascii=False, default=str
            )},
        ],
        temperature=0.2,
        max_tokens=1500,
    )
    return {
        "provider": os.getenv("AI_PROVIDER", "openai_compatible"),
        "model": model,
        "analysis": response.choices[0].message.content,
        "human_verification_required": True,
        "testing_enabled": False,
    }

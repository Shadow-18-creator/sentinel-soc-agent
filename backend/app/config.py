import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    APP_NAME: str = "Sentinel SOC Agent"
    APP_VERSION: str = "1.0.0"

    # Defaults to zero-config local SQLite for immediate development.
    # Set DATABASE_URL=postgresql://sentinel:sentinel@postgres:5432/sentinel in Docker/prod.
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./sentinel.db",
    )

    # Optional infrastructure services (graceful local fallback when not configured)
    REDIS_URL: str = os.getenv("REDIS_URL", "")
    OPENSEARCH_URL: str = os.getenv("OPENSEARCH_URL", "")
    OPENSEARCH_INDEX: str = os.getenv("OPENSEARCH_INDEX", "sentinel-logs")

    # Optional LLM providers for AI-generated incident explanations
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    # Optional external threat intel API
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")

    # Deterministic policy safety guardrails
    PROTECTED_ACCOUNTS: set[str] = {
        a.strip().lower()
        for a in os.getenv("PROTECTED_ACCOUNTS", "root,breakglass-admin,sentinel-system").split(",")
        if a.strip()
    }
    CORS_ORIGINS: list[str] = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
        ).split(",")
        if o.strip()
    ]


settings = Settings()

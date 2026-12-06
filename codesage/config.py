"""CodeSage global configuration."""

import os
from pathlib import Path
from pydantic_settings import BaseSettings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
CHROMA_DIR = DATA_DIR / "chroma"


class Settings(BaseSettings):
    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

    # LLM
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    deepseek_api_key: str = ""
    mimo_api_key: str = ""
    mimo_base_url: str = "https://api.xiaomimimo.com/v1"
    default_llm_backend: str = "anthropic"
    default_llm_model: str = "claude-opus-4-7"

    # Embedding
    embedding_backend: str = "local"
    local_embedding_model: str = "all-MiniLM-L6-v2"
    hf_endpoint: str = ""

    # ChromaDB
    chroma_persist_dir: str = str(CHROMA_DIR)

    # GPU
    cuda_visible_devices: str = "3"

    # Server
    host: str = "0.0.0.0"
    port: int = 8000
    cors_origins: str = "http://localhost:3000,http://localhost:5173"

    # Logging
    log_level: str = "INFO"


settings = Settings()

# Apply GPU device before any CUDA initialization
if settings.cuda_visible_devices:
    os.environ.setdefault("CUDA_VISIBLE_DEVICES", settings.cuda_visible_devices)

# Apply HF endpoint from settings if set
if settings.hf_endpoint:
    os.environ.setdefault("HF_ENDPOINT", settings.hf_endpoint)

# Create data directories
for d in [DATA_DIR, CHROMA_DIR]:
    d.mkdir(parents=True, exist_ok=True)

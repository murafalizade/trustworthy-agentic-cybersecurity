from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE_PATH = BASE_DIR / "../../../.env"

class Settings(BaseSettings):
    model_config = SettingsConfigDict(validate_default=True, env_file=ENV_FILE_PATH)

    NVIDIA_API_KEY: SecretStr = "API_KEY"
    # Groq free tier. Metered per-model on tokens/minute (not just
    # requests/minute), so throughput is bounded by prompt size, not call
    # rate -- see the batching constants in the CTI/ID agents.
    GROQ_API_KEY: SecretStr = "API_KEY"
    # Optional: Google AI Studio key. Set it to use free-tier Gemini models —
    # any model id starting with "gemini" routes to Google instead of NVIDIA
    # (see utils/llm.py).
    GOOGLE_API_KEY: Optional[SecretStr] = None
    ENV: str = 'development'
    # The LAB's Elasticsearch: holds the simulated bank's banking-* log
    # indices, i.e. what the ID watcher READS (see id_agent/es_source.py).
    ELASTICSEARCH_URL: Optional[str] = None
    ELASTICSEARCH_API_KEY: Optional[SecretStr] = None
    ELASTICSEARCH_USERNAME: Optional[str] = None
    ELASTICSEARCH_PASSWORD: Optional[SecretStr] = None

    # The TRACE sink: where the agents' own per-step traces are WRITTEN
    # (cti-agent-traces / id-agent-traces). Deliberately a separate setting:
    # the two are usually different clusters (the compose stack here binds
    # 9201/5602 next to the lab's 9200/5601), and reusing ELASTICSEARCH_URL
    # for both would silently repoint the watcher at the trace cluster, where
    # no banking-* log exists. Falls back to ELASTICSEARCH_* when unset, so a
    # single-cluster setup still works with no extra config.
    TRACE_ELASTICSEARCH_URL: Optional[str] = None
    TRACE_ELASTICSEARCH_API_KEY: Optional[SecretStr] = None
    TRACE_ELASTICSEARCH_USERNAME: Optional[str] = None
    TRACE_ELASTICSEARCH_PASSWORD: Optional[SecretStr] = None

    # Free-text description of the vendors/products/stack we actually run,
    # used by the CTI intel ingest cycle to judge whether a KEV entry is
    # relevant to us before saving it. Empty/unset fails open (treat
    # everything as relevant) rather than silently dropping intel.
    MONITORED_STACK: Optional[str] = None

@lru_cache()
def get_settings():
    return Settings()
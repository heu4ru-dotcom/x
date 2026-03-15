import os
import sys
import logging
import yaml
from pathlib import Path
from typing import List, Optional, Any

# Constants
PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = PROJECT_ROOT / ".env"
CONFIG_YAML_PATH = PROJECT_ROOT / "config.yaml"

logger = logging.getLogger("CyberGuardConfig")

def load_env():
    """Authoritative Environment Loader."""
    from dotenv import load_dotenv
    env_file = os.environ.get("CG_ENV_FILE", str(ENV_PATH))
    if os.path.exists(env_file):
        load_dotenv(env_file, override=True)

class AttrDict(dict):
    """Dictionary that allows attribute access and auto-creates missing sections."""
    def __init__(self, *args, **kwargs):
        super(AttrDict, self).__init__(*args, **kwargs)
        for key, value in self.items():
            if isinstance(value, dict):
                self[key] = AttrDict(value)
    
    def __getattr__(self, key):
        if key not in self:
            self[key] = AttrDict()
        return self[key]

    def __setattr__(self, key, value):
        self[key] = value

class Config:
    """Consolidated Settings Accessor with YAML support."""
    
    def __init__(self):
        self._yaml_config = AttrDict()
        self.load_yaml()

    def load_yaml(self):
        """Load settings from config.yaml."""
        if os.path.exists(CONFIG_YAML_PATH):
            try:
                with open(CONFIG_YAML_PATH, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                    self._yaml_config = AttrDict(data)
            except Exception as e:
                logger.error(f"Failed to load config.yaml: {e}")

    def __getattr__(self, key):
        """Proxy missing attributes to the YAML config."""
        return getattr(self._yaml_config, key)

    @property
    def PROJECT_ROOT(self) -> Path:
        return PROJECT_ROOT
        return PROJECT_ROOT
        
    @property
    def DB_PATH(self) -> str:
        custom = os.environ.get("CG_DB_PATH")
        if custom: return custom
        return str(PROJECT_ROOT / "storage" / "cyberguard.db")

    @property
    def EVIDENCE_DIR(self) -> Path:
        custom = os.environ.get("CG_EVIDENCE_DIR")
        if custom: return Path(custom)
        return PROJECT_ROOT / "evidence_packs"

    @property
    def SESSION_SECRET(self) -> str:
        return os.environ.get("CG_SESSION_SECRET", "")

    @property
    def TELEGRAM_BOT_TOKEN(self) -> str:
        return os.environ.get("CG_TELEGRAM_BOT_TOKEN", "")

    @property
    def TELEGRAM_ADMIN_ID(self) -> int:
        try:
            return int(os.environ.get("CG_TELEGRAM_ADMIN_ID", "0"))
        except:
            return 0
            
    @property
    def APPROVAL_TTL(self) -> int:
        return int(os.environ.get("CG_TELEGRAM_APPROVAL_TTL_SECONDS", "3600"))
        
    @property
    def ADMIN_IPS(self) -> List[str]:
        return os.environ.get("CG_ADMIN_IP_ALLOWLIST", "127.0.0.1,::1").split(",")

    @property
    def DISABLE_SSRF_GUARD(self) -> bool:
        return os.environ.get("CG_DISABLE_SSRF_GUARD", "0") == "1"

    @property
    def GEMINI_API_KEY(self) -> str:
        return os.environ.get("CG_GEMINI_API_KEY", "")

settings = Config()

def get_config():
    return settings

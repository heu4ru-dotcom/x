"""
Model Loader for CyberGuard-AI
Supports Ollama, HuggingFace, and Gemini (Google AI) models.

Backend selection:
  - Model names starting with "gemini-" → Google Generative AI API
  - All other model names → Ollama (default)
  - HuggingFace → explicit backend="huggingface"

Gemini Key Rotation:
  - Multiple API keys are supported via GeminiKeyPool.
  - If a key fails (rate limit, quota, network), the system rotates to the
    next available key automatically.
  - Keys are loaded from CG_GEMINI_API_KEYS (comma-separated) or individual
    CG_GEMINI_API_KEY, with hardcoded defaults as fallback.
"""

import logging
import os
import time
import threading
from typing import Optional, Dict, Any, List
import torch
import ollama
from transformers import AutoTokenizer, AutoModelForCausalLM
from rich.console import Console

from .config import Config, get_config

logger = logging.getLogger(__name__)
console = Console()

# ---------------------------------------------------------------------------
# Gemini detection helper
# ---------------------------------------------------------------------------
def _is_gemini_model(name: str) -> bool:
    """Return True if the model name indicates a Gemini/Google AI model."""
    if not name:
        return False
    lower = name.lower()
    return lower.startswith("gemini-") or lower.startswith("gemini/")


def _is_lmstudio_model(name: str) -> bool:
    """Return True if the model name indicates an LM Studio model."""
    if not name:
        return False
    lower = name.lower()
    return lower.startswith("lmstudio/") or lower.startswith("lms/")


# ---------------------------------------------------------------------------
# Gemini Key Pool — automatic failover rotation
# ---------------------------------------------------------------------------
_DEFAULT_GEMINI_KEYS = [
    "AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo",
    "AIzaSyBz4YfP8eXe8_ua-vdO5z1WMBSMcQaz678",
    "AIzaSyDg7UWa2y_R5trpJyZ017hWy-77D8ZRrLI",
    "AIzaSyCRjVfdud3BKXc9byCVy2L5B0dCfoucIRI",
    "AIzaSyCk26s_hb0vPcLlXidCFXsCZ90yIt7AJjg",
    "AIzaSyAA0i0NKKCHYAKm0yuCzJT1skAWZZH0fKk",
    "AIzaSyBnnl_us6RsURq1q8P04oTBfwObREgQjhU",
]


class GeminiKeyPool:
    """
    Thread-safe Gemini API key rotation pool.

    Usage:
        pool = GeminiKeyPool()
        key = pool.get_key()        # returns next healthy key
        pool.mark_failed(key)       # mark a key as failed (rate limit / quota)
        pool.mark_success(key)      # reset failure count on success
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._keys: List[str] = self._load_keys()
        self._index: int = 0
        # key -> {"failures": int, "last_fail": float, "cooldown_until": float}
        self._status: Dict[str, Dict] = {k: {"failures": 0, "last_fail": 0, "cooldown_until": 0} for k in self._keys}
        logger.info(f"[GeminiKeyPool] Initialized with {len(self._keys)} keys")

    def _load_keys(self) -> List[str]:
        """Load keys: env multi-key > env single-key > defaults."""
        # 1. Try CG_GEMINI_API_KEYS (comma-separated)
        multi = os.environ.get("CG_GEMINI_API_KEYS", "")
        if multi:
            keys = [k.strip() for k in multi.split(",") if k.strip()]
            if keys:
                return keys

        # 2. Try CG_GEMINI_API_KEY (single)
        single = os.environ.get("CG_GEMINI_API_KEY", "")
        if single:
            # Prepend to defaults (env key gets priority)
            all_keys = [single] + [k for k in _DEFAULT_GEMINI_KEYS if k != single]
            return all_keys

        # 3. Use defaults
        return list(_DEFAULT_GEMINI_KEYS)

    def get_key(self) -> Optional[str]:
        """Get the next available key, skipping cooled-down ones."""
        with self._lock:
            now = time.time()
            # Try all keys starting from current index
            for _ in range(len(self._keys)):
                key = self._keys[self._index]
                status = self._status[key]
                self._index = (self._index + 1) % len(self._keys)

                if now >= status["cooldown_until"]:
                    return key

            # All keys are in cooldown — return the one with earliest cooldown
            earliest = min(self._keys, key=lambda k: self._status[k]["cooldown_until"])
            wait = self._status[earliest]["cooldown_until"] - now
            if wait > 0:
                logger.warning(f"[GeminiKeyPool] All keys in cooldown. Shortest wait: {wait:.1f}s")
            return earliest

    def mark_failed(self, key: str) -> None:
        """Mark a key as failed and set cooldown based on failure count."""
        with self._lock:
            if key not in self._status:
                return
            status = self._status[key]
            status["failures"] += 1
            status["last_fail"] = time.time()
            # Exponential backoff: 10s, 30s, 60s, 120s... max 300s
            cooldown = min(10 * (2 ** (status["failures"] - 1)), 300)
            status["cooldown_until"] = time.time() + cooldown
            masked = key[:10] + "..." + key[-4:]
            logger.warning(
                f"[GeminiKeyPool] Key {masked} failed ({status['failures']}x). "
                f"Cooldown: {cooldown}s. Rotating to next key."
            )

    def mark_success(self, key: str) -> None:
        """Reset failure count on successful use."""
        with self._lock:
            if key in self._status:
                self._status[key] = {"failures": 0, "last_fail": 0, "cooldown_until": 0}

    @property
    def total_keys(self) -> int:
        return len(self._keys)

    @property
    def healthy_keys(self) -> int:
        now = time.time()
        return sum(1 for k in self._keys if now >= self._status[k]["cooldown_until"])


# Global singleton
_gemini_key_pool: Optional[GeminiKeyPool] = None

def get_gemini_key_pool() -> GeminiKeyPool:
    """Get or create the global Gemini key pool."""
    global _gemini_key_pool
    if _gemini_key_pool is None:
        _gemini_key_pool = GeminiKeyPool()
    return _gemini_key_pool


class OllamaUnavailableError(RuntimeError):
    """Raised when the Ollama service is not reachable."""
    pass


class ModelLoader:
    """
    Load and manage language models.
    Supports Ollama for local deployment, HuggingFace for research,
    and Gemini (Google AI) for cloud-powered analysis.
    """
    
    def __init__(self, config: Optional[Config] = None):
        self.config = config or get_config()
        self.model = None
        self.tokenizer = None
        self.backend = "ollama"  # Default to Ollama
        # Use explicit host to avoid OLLAMA_HOST=0.0.0.0 env var issue
        self._ollama_client = ollama.Client(host=self.config.ollama.host)
        # Gemini state
        self._gemini_model = None
        self._gemini_available = False
        self._fallback_ollama_model: Optional[str] = None  # for Gemini→Ollama fallback
        self.device = self._detect_device()

    def check_health(self, timeout_sec: int = 5) -> bool:
        """
        Verify Ollama service is reachable.
        Returns True if healthy, raises OllamaUnavailableError if not.
        """
        import httpx
        host = self.config.ollama.host
        try:
            resp = httpx.get(f"{host}/api/tags", timeout=timeout_sec)
            if resp.status_code == 200:
                logger.info(f"Ollama health check OK ({host})")
                return True
            else:
                raise OllamaUnavailableError(
                    f"Ollama returned HTTP {resp.status_code} at {host}. "
                    f"Ensure Ollama is running: 'ollama serve'"
                )
        except httpx.ConnectError:
            raise OllamaUnavailableError(
                f"Cannot connect to Ollama at {host}. "
                f"Ensure Ollama is running: 'ollama serve'"
            )
        except httpx.TimeoutException:
            raise OllamaUnavailableError(
                f"Ollama at {host} did not respond within {timeout_sec}s. "
                f"Service may be overloaded or down."
            )

        
    def _detect_device(self) -> str:
        """Detect available compute device"""
        if self.config.model.use_gpu and torch.cuda.is_available():
            device = "cuda"
            gpu_name = torch.cuda.get_device_name(0)
            gpu_memory = torch.cuda.get_device_properties(0).total_memory / 1024**3
            logger.info(f"GPU detected: {gpu_name} ({gpu_memory:.2f} GB)")
            print(f"  [+] GPU: {gpu_name} ({gpu_memory:.2f} GB)")
        else:
            device = "cpu"
            logger.info("Using CPU")
            print("  [!] Using CPU (GPU not available)")
        return device
    
    def list_ollama_models(self) -> List[str]:
        """List available Ollama models"""
        try:
            response = self._ollama_client.list()
            model_names = [m.model for m in response.models]
            return model_names
        except Exception as e:
            logger.error(f"Failed to list Ollama models: {e}")
            return []
    
    def pull_ollama_model(self, model_name: str):
        """Pull a model from Ollama repository"""
        print(f"  Pulling model: {model_name}")
        print("  Please wait, this may take several minutes...")
        
        try:
            self._ollama_client.pull(model_name)
            print(f"  [+] Model {model_name} ready")
            
        except Exception as e:
            logger.error(f"Failed to pull model {model_name}: {e}")
            print(f"  [-] Failed to pull model: {e}")
            raise
    
    def load_ollama_model(self, model_name: Optional[str] = None) -> bool:
        """
        Load model via Ollama
        Returns True if successful
        """
        model_name = model_name or self.config.model.name
        
        print(f"\n  Loading model via Ollama: {model_name}")
        
        try:
            # Check if model exists
            available_models = self.list_ollama_models()
            
            if not any(model_name in m for m in available_models):
                print(f"  [i] Model {model_name} not found locally, pulling...")
                self.pull_ollama_model(model_name)
            
            # Test the model
            print("  Testing model connection...")
            response = self._ollama_client.generate(
                model=model_name,
                prompt="Test",
                options={'num_predict': 1}
            )
            
            if response:
                self.model = model_name
                self.backend = "ollama"
                print(f"  [+] Model loaded successfully\n")
                logger.info(f"Ollama model {model_name} loaded successfully")
                return True
            
        except Exception as e:
            logger.error(f"Failed to load Ollama model: {e}")
            print(f"  [-] Failed to load model: {e}")
            return False

    # ------------------------------------------------------------------
    # Gemini (Google Generative AI) — with key + model rotation
    # ------------------------------------------------------------------
    # Model fallback chain: each model has separate quota at Google
    _GEMINI_MODEL_FALLBACKS = [
        "gemini-2.0-flash",
        "gemini-1.5-flash",
        "gemini-2.0-pro",
        "gemini-1.5-pro",
    ]

    def load_gemini_model(self, model_name: Optional[str] = None) -> bool:
        """
        Load model via Google Gemini API with key + model rotation.

        Strategy:
          1. Try the requested model with all keys.
          2. If ALL keys fail with quota errors (429), try the next model
             in the fallback chain (each model has separate quota).
          3. Repeat until a working model+key combo is found or all exhausted.

        Returns True if successful.
        """
        model_name = model_name or self.config.model.get("name", "gemini-2.0-flash")
        pool = get_gemini_key_pool()

        try:
            from google import generativeai as genai
        except ImportError:
            logger.warning(
                "google-generativeai package not installed. "
                "Install with: pip install google-generativeai"
            )
            print("  [!] google-generativeai not installed — falling back to Ollama")
            return False

        # Build model try order: requested model first, then fallbacks
        models_to_try = [model_name]
        for fb in self._GEMINI_MODEL_FALLBACKS:
            if fb not in models_to_try:
                models_to_try.append(fb)

        print(f"\n  Loading Gemini AI ({pool.total_keys} keys × {len(models_to_try)} models)")

        for model_idx, try_model in enumerate(models_to_try):
            print(f"\n  === Model {model_idx + 1}/{len(models_to_try)}: {try_model} ===")
            all_quota = True  # Track if ALL failures are quota-related

            for attempt in range(pool.total_keys):
                api_key = pool.get_key()
                if not api_key:
                    break

                masked = api_key[:10] + "..." + api_key[-4:]
                print(f"  Trying key #{attempt + 1}: {masked}")

                try:
                    genai.configure(api_key=api_key)
                    self._gemini_model = genai.GenerativeModel(try_model)
                    test_resp = self._gemini_model.generate_content(
                        "Respond with OK",
                        generation_config=genai.types.GenerationConfig(
                            max_output_tokens=5,
                            temperature=0.0,
                        ),
                    )
                    if test_resp and test_resp.text:
                        pool.mark_success(api_key)
                        self.model = try_model
                        self.backend = "gemini"
                        self._gemini_available = True
                        self._current_gemini_key = api_key
                        print(f"  [+] Gemini {try_model} loaded! (key #{attempt + 1})\n")
                        logger.info(f"Gemini model {try_model} loaded with key {masked}")
                        return True
                    else:
                        pool.mark_failed(api_key)
                        logger.warning(f"Gemini empty response with key {masked}")
                        all_quota = False
                        continue

                except Exception as e:
                    err_str = str(e)
                    is_quota = "429" in err_str and "quota" in err_str.lower()
                    pool.mark_failed(api_key)
                    if not is_quota:
                        all_quota = False
                    logger.warning(f"Gemini key {masked} failed on {try_model}: {e}")
                    print(f"  [-] Key #{attempt + 1} failed: {err_str[:80]}")
                    continue

            # All keys failed for this model
            if all_quota and model_idx < len(models_to_try) - 1:
                print(f"  [!] All keys quota-exhausted for {try_model} — trying next model...")
                # Reset pool cooldowns for the next model (different quota)
                for key in pool._keys:
                    pool.mark_success(key)
            else:
                break

        logger.error("All Gemini models and keys exhausted — falling back to Ollama")
        print("  [!] All Gemini models/keys failed — falling back to Ollama")
        return False

    @property
    def gemini_available(self) -> bool:
        """Check if Gemini backend is active."""
        return self._gemini_available and self._gemini_model is not None
    
    # ------------------------------------------------------------------
    # LM Studio (OpenAI-compatible local server)
    # ------------------------------------------------------------------

    def list_lmstudio_models(self) -> list:
        """List models currently loaded in LM Studio."""
        import httpx
        host = self.config.lmstudio.host
        try:
            resp = httpx.get(f"{host}/v1/models", timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                models = [m["id"] for m in data.get("data", [])]
                return models
            return []
        except Exception as e:
            logger.debug(f"LM Studio not reachable at {host}: {e}")
            return []

    def load_lmstudio_model(self, model_name: Optional[str] = None) -> bool:
        """
        Load model via LM Studio's OpenAI-compatible API.

        model_name format: "lmstudio/<model-id>" or "lms/<model-id>"
        The prefix is stripped before sending to LM Studio API.
        If no specific model given, uses whatever is loaded in LM Studio.

        Returns True if successful.
        """
        import httpx
        host = self.config.lmstudio.host
        timeout = self.config.lmstudio.timeout

        # Strip prefix if present
        if model_name:
            for prefix in ("lmstudio/", "lms/"):
                if model_name.lower().startswith(prefix):
                    model_name = model_name[len(prefix):]
                    break

        print(f"\n  Loading model via LM Studio: {model_name or '(auto-detect)'}")
        print(f"  Server: {host}")

        # 1. Check LM Studio is running
        try:
            resp = httpx.get(f"{host}/v1/models", timeout=5)
            if resp.status_code != 200:
                print(f"  [-] LM Studio returned HTTP {resp.status_code}")
                return False

            available = resp.json().get("data", [])
            if not available:
                print("  [-] No models loaded in LM Studio. Load a model first.")
                return False

            available_ids = [m["id"] for m in available]
            print(f"  Available models: {', '.join(available_ids)}")

            # 2. Select model
            if model_name:
                # Try exact match first, then partial match
                if model_name in available_ids:
                    selected = model_name
                else:
                    # Partial match (user might type short name)
                    matches = [m for m in available_ids if model_name.lower() in m.lower()]
                    if matches:
                        selected = matches[0]
                        print(f"  [i] Partial match: '{model_name}' → '{selected}'")
                    else:
                        print(f"  [-] Model '{model_name}' not found in LM Studio")
                        print(f"  Available: {', '.join(available_ids)}")
                        return False
            else:
                # Auto: use first loaded model
                selected = available_ids[0]
                print(f"  [i] Auto-selected: {selected}")

            # 3. Test with a simple completion
            print("  Testing model connection...")
            test_resp = httpx.post(
                f"{host}/v1/chat/completions",
                json={
                    "model": selected,
                    "messages": [{"role": "user", "content": "Respond with OK"}],
                    "max_tokens": 5,
                    "temperature": 0.0
                },
                timeout=30
            )

            if test_resp.status_code == 200:
                data = test_resp.json()
                text = data.get("choices", [{}])[0].get("message", {}).get("content", "")
                if text:
                    self.model = selected
                    self.backend = "lmstudio"
                    self._lmstudio_host = host
                    self._lmstudio_timeout = timeout
                    # Detect actual context length from model info
                    try:
                        ctx = None
                        # Method 1: Check OpenAI-compatible /v1/models response
                        for m in available:
                            if m.get("id") == selected:
                                ctx = m.get("context_length") or m.get("max_model_len") or m.get("max_context_length")
                                break

                        # Method 2: Query LM Studio native API /api/v1/models (has full model details)
                        if not ctx:
                            try:
                                lms_resp = httpx.get(f"{host}/api/v1/models", timeout=5)
                                if lms_resp.status_code == 200:
                                    lms_models = lms_resp.json().get("models", lms_resp.json().get("data", []))
                                    for lm in lms_models:
                                        lm_key = lm.get("key") or lm.get("id") or ""
                                        if lm_key == selected or selected in lm_key:
                                            # Check top-level max_context_length
                                            ctx = lm.get("max_context_length")
                                            # Also check loaded_instances config
                                            if not ctx:
                                                for inst in lm.get("loaded_instances", []):
                                                    cfg = inst.get("config", {})
                                                    ctx = cfg.get("context_length")
                                                    if ctx:
                                                        break
                                            if ctx:
                                                break
                                    logger.info(f"[LM_STUDIO] Native API context detection: {ctx}")
                            except Exception as e:
                                logger.debug(f"[LM_STUDIO] Native API query failed: {e}")

                        self._lmstudio_context = ctx or 4096
                        print(f"  [i] Model context window: {self._lmstudio_context} tokens")
                        if self._lmstudio_context < 8192:
                            print(f"  [!] WARNING: Model context is only {self._lmstudio_context} tokens. Recommend >= 16384 in LM Studio settings.")
                            logger.warning(f"[LM_STUDIO] Model context is only {self._lmstudio_context} tokens — risk of overflow")
                        elif self._lmstudio_context >= 32768:
                            print(f"  [+] Excellent! Large context window ({self._lmstudio_context} tokens) — Smart Chunking will be minimal.")
                    except Exception:
                        self._lmstudio_context = 4096
                    print(f"  [+] LM Studio model loaded: {selected}")
                    print(f"  [+] Test response: {text.strip()[:50]}\n")
                    logger.info(f"LM Studio model {selected} loaded from {host} (context={getattr(self, '_lmstudio_context', '?')})")
                    return True
                else:
                    print("  [-] LM Studio returned empty response")
                    return False
            else:
                print(f"  [-] LM Studio test failed: HTTP {test_resp.status_code}")
                err = test_resp.json().get("error", {}).get("message", test_resp.text[:100])
                print(f"  [-] Error: {err}")
                return False

        except httpx.ConnectError:
            print(f"  [-] Cannot connect to LM Studio at {host}")
            print(f"  [-] Make sure LM Studio is running and the server is started")
            print(f"  [-] In LM Studio: go to 'Local Server' tab → click 'Start Server'")
            return False
        except httpx.TimeoutException:
            print(f"  [-] LM Studio at {host} timed out")
            return False
        except Exception as e:
            logger.error(f"LM Studio load failed: {e}")
            print(f"  [-] Failed: {e}")
            return False

    def _generate_lmstudio(self, prompt: str, **kwargs) -> str:
        """Generate using LM Studio's OpenAI-compatible chat/completions API."""
        import httpx

        host = getattr(self, '_lmstudio_host', self.config.lmstudio.host)
        timeout = getattr(self, '_lmstudio_timeout', self.config.lmstudio.timeout)

        temperature = kwargs.get('temperature', self.config.model.temperature)
        max_tokens = kwargs.get('max_tokens', self.config.model.max_tokens)
        max_tokens_int = int(max_tokens) if max_tokens else 2048

        # ── Context Length Validation & Smart Chunking ──
        context_length = getattr(self, '_lmstudio_context', None) or getattr(self.config.lmstudio, 'context_length', 32768)
        buffer_tokens = 200  # safety margin
        max_prompt_tokens = context_length - max_tokens_int - buffer_tokens
        max_chars = int(max_prompt_tokens * 3.5)

        # Estimate token count (~3.5 chars per token for 8B models)
        estimated_tokens = len(prompt) / 3.5
        if estimated_tokens > max_prompt_tokens:
            original_len = len(prompt)

            # ── Smart Chunking (Map-Reduce) ──
            # If the prompt contains evidence blocks, chunk and summarize each
            # instead of blindly truncating. This preserves information from ALL files.
            if kwargs.get("enable_chunking", True) and original_len > max_chars * 2:
                return self._chunked_generate(prompt, max_chars, host, timeout, temperature, max_tokens_int)

            # Simple truncation for prompts that are only slightly over the limit
            prompt = prompt[:max_chars] + "\n\n[TRUNCATED — prompt exceeded context limit, remaining content removed]"
            logger.warning(
                f"[LM_STUDIO] Prompt truncated: {original_len} chars (~{int(estimated_tokens)} tokens) "
                f"→ {len(prompt)} chars. Context limit: {context_length} tokens."
            )

        return self._send_lmstudio_request(prompt, host, timeout, temperature, max_tokens_int)

    def _chunked_generate(self, prompt: str, max_chars: int, host: str,
                           timeout: int, temperature: float, max_tokens: int) -> str:
        """
        Map-Reduce generation for prompts that exceed context length.

        1. MAP: Split evidence into chunks, ask model to extract key findings from each
        2. REDUCE: Merge chunk summaries and ask model for final analysis
        """
        import re

        # Extract the task instruction (first ~500 chars) and the evidence body
        # The task instruction is typically before the evidence block
        task_boundary = max(500, max_chars // 4)
        task_section = prompt[:task_boundary]
        evidence_section = prompt[task_boundary:]

        # Split evidence into chunks that fit within context
        chunk_size = max_chars - len(task_section) - 500  # reserve space for instructions
        if chunk_size < 500:
            chunk_size = max_chars // 2

        chunks = []
        for i in range(0, len(evidence_section), chunk_size):
            chunks.append(evidence_section[i:i + chunk_size])

        logger.info(
            f"[SMART_CHUNK] Splitting {len(prompt)} chars into {len(chunks)} chunks "
            f"(chunk_size={chunk_size}, context={max_chars})"
        )

        # MAP phase: extract key findings from each chunk
        chunk_summaries = []
        for idx, chunk in enumerate(chunks):
            map_prompt = (
                f"You are a security analyst. Extract ALL security-relevant findings from this evidence chunk "
                f"({idx + 1}/{len(chunks)}). List each finding with: type, location, severity, evidence.\n\n"
                f"=== EVIDENCE CHUNK {idx + 1} ===\n{chunk}\n\n"
                f"List findings as bullet points. If no findings, say 'No findings in this chunk.'"
            )
            try:
                summary = self._send_lmstudio_request(map_prompt, host, timeout, temperature, max_tokens)
                chunk_summaries.append(f"[Chunk {idx + 1}] {summary}")
                logger.info(f"[SMART_CHUNK] Chunk {idx + 1}/{len(chunks)} processed: {len(summary)} chars")
            except Exception as e:
                logger.warning(f"[SMART_CHUNK] Chunk {idx + 1} failed: {e}")
                chunk_summaries.append(f"[Chunk {idx + 1}] Processing failed: {e}")

        # REDUCE phase: merge summaries into final answer
        merged = "\n\n".join(chunk_summaries)
        if len(merged) > max_chars - len(task_section):
            merged = merged[:max_chars - len(task_section)]

        reduce_prompt = (
            f"{task_section}\n\n"
            f"=== MERGED EVIDENCE SUMMARIES ({len(chunks)} chunks analyzed) ===\n"
            f"{merged}\n\n"
            f"Based on ALL chunk summaries above, provide your complete analysis."
        )
        logger.info(f"[SMART_CHUNK] Reduce phase: {len(reduce_prompt)} chars")
        return self._send_lmstudio_request(reduce_prompt, host, timeout, temperature, max_tokens)

    def _send_lmstudio_request(self, prompt: str, host: str, timeout: int,
                                temperature: float, max_tokens: int, retry_count: int = 0) -> str:
        """Internal: send request to LM Studio with aggressive context-error retry (up to 3 attempts)."""
        import httpx

        max_retries = 3

        # JSON request detection for stabilization
        _is_json_request = any(k in prompt for k in [
            '"next_actions"', '"tasks"', 'JSON object', 'REQUIRED OUTPUT FORMAT'
        ])

        # System message ensures reasoning is disabled and only JSON is produced
        _system_msg = (
            "You are a security tool that outputs ONLY raw JSON. "
            "Do NOT think out loud. Do NOT use <think> tags. "
            "Do NOT add any explanation before or after the JSON. "
            "Start your response IMMEDIATELY with { and end with }."
            if _is_json_request else
            "You are a cybersecurity expert assistant."
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": _system_msg},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.1 if _is_json_request else (float(temperature) if temperature else 0.6),
            "max_tokens": max_tokens,
            "stream": False
        }


        try:
            resp = httpx.post(
                f"{host}/v1/chat/completions",
                json=payload,
                timeout=timeout
            )

            if resp.status_code == 200:
                data = resp.json()
                text = data["choices"][0]["message"]["content"]
                return text.strip()
            else:
                # Safely extract error message — LM Studio may return str or dict
                try:
                    error_body = resp.json()
                    if isinstance(error_body, dict):
                        err_obj = error_body.get("error", {})
                        if isinstance(err_obj, str):
                            err = err_obj
                        elif isinstance(err_obj, dict):
                            err = err_obj.get("message", resp.text[:200])
                        else:
                            err = str(err_obj)[:200]
                    else:
                        err = str(error_body)[:200]
                except Exception:
                    err = resp.text[:200]

                # Context overflow detection — retry with 50% truncation (up to 3 times)
                # 3 retries: 100% → 50% → 25% → 12.5% — handles 4096→32768 mismatch
                context_keywords = ["n_ctx", "context", "token limit", "context_length", "n_keep"]
                if retry_count < max_retries and any(kw in err.lower() for kw in context_keywords):
                    logger.warning(
                        f"[LM_STUDIO] Context overflow (attempt {retry_count + 1}/{max_retries}): {err}. "
                        f"Retrying with 50% truncation."
                    )
                    half_prompt = prompt[:len(prompt) // 2] + "\n\n[TRUNCATED — emergency context reduction]"
                    return self._send_lmstudio_request(half_prompt, host, timeout, temperature, max_tokens, retry_count=retry_count + 1)

                raise RuntimeError(f"LM Studio API error (HTTP {resp.status_code}): {err}")

        except httpx.TimeoutException:
            raise RuntimeError(
                f"LM Studio generation timed out after {timeout}s. "
                f"The model may be too large or the prompt too long."
            )
        except httpx.ConnectError:
            raise RuntimeError(
                f"Lost connection to LM Studio at {host}. "
                f"Make sure the server is still running."
            )

    def load_huggingface_model(self, model_name: str) -> bool:
        """
        Load model from HuggingFace
        For research and advanced usage
        """
        console.print(f"\n[bold cyan]Loading HuggingFace model:[/bold cyan] {model_name}")
        
        try:
            # Load tokenizer
            console.print("[cyan]Loading tokenizer...[/cyan]")
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            console.print("[green]+[/green] Tokenizer loaded")
            
            # Load model
            console.print("[cyan]Loading model...[/cyan]")
            self.model = AutoModelForCausalLM.from_pretrained(
                model_name,
                torch_dtype=torch.float16 if self.device == "cuda" else torch.float32,
                device_map="auto" if self.device == "cuda" else None,
            )
            console.print("[green]+[/green] Model loaded")
            
            self.backend = "huggingface"
            console.print(f"[green]+[/green] HuggingFace model loaded successfully\n")
            logger.info(f"HuggingFace model {model_name} loaded successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to load HuggingFace model: {e}")
            console.print(f"[red]-[/red] Failed to load model: {e}")
            return False
    
    def load(self, model_name: Optional[str] = None, backend: str = "auto") -> bool:
        """
        Load model with specified backend.

        Args:
            model_name: Model name (None uses config default).
                        Names starting with 'gemini-' auto-select the Gemini backend.
                        Names starting with 'lmstudio/' or 'lms/' auto-select LM Studio.
            backend:    'auto' (detect from name), 'ollama', 'gemini', 'lmstudio', or 'huggingface'

        Returns:
            True if successful
        """
        model_name = model_name or self.config.model.name

        # Auto-detect backend from model name
        if backend == "auto":
            if _is_gemini_model(model_name):
                backend = "gemini"
            elif _is_lmstudio_model(model_name):
                backend = "lmstudio"
            else:
                backend = "ollama"

        if backend == "lmstudio":
            success = self.load_lmstudio_model(model_name)
            if success:
                return True
            # Fallback: try Ollama
            fallback = self.config.model.get("fallback", "qwen2.5:7b")
            logger.info(f"LM Studio unavailable — falling back to Ollama ({fallback})")
            print(f"  [i] Falling back to Ollama model: {fallback}")
            return self.load_ollama_model(fallback)
        elif backend == "gemini":
            success = self.load_gemini_model(model_name)
            if success:
                return True
            # Fallback: try loading a default Ollama model
            fallback = self.config.model.get("fallback", "qwen2.5:7b")
            logger.info(f"Gemini unavailable — falling back to Ollama ({fallback})")
            print(f"  [i] Falling back to Ollama model: {fallback}")
            self._fallback_ollama_model = fallback
            return self.load_ollama_model(fallback)
        elif backend == "ollama":
            return self.load_ollama_model(model_name)
        elif backend == "huggingface":
            return self.load_huggingface_model(model_name)
        else:
            raise ValueError(f"Unknown backend: {backend}")
    
    def generate(self, prompt: str, **kwargs) -> str:
        """
        Generate text using loaded model.
        
        Args:
            prompt: Input prompt
            **kwargs: Additional generation parameters
        
        Returns:
            Generated text
        """
        if self.model is None:
            raise RuntimeError("No model loaded. Call load() first.")
        
        # v6.1: Wrapped entire generation in try-except to catch and log exceptions
        try:
            if self.backend == "gemini":
                try:
                    return self._generate_gemini(prompt, **kwargs)
                except Exception as e:
                    logger.warning(f"Gemini generate failed, falling back to Ollama: {e}")
                    # Runtime fallback: switch to Ollama for the rest of the session
                    fallback = self._fallback_ollama_model or "qwen2.5:7b"
                    if self.load_ollama_model(fallback):
                        return self._generate_ollama(prompt, **kwargs)
                    raise RuntimeError(f"Both Gemini and Ollama fallback failed: {e}")
            elif self.backend == "lmstudio":
                try:
                    return self._generate_lmstudio(prompt, **kwargs)
                except Exception as e:
                    logger.warning(f"LM Studio generate failed, attempting fallback: {e}")
                    # Runtime fallback: try Ollama
                    fallback = self.config.model.get("fallback", "qwen2.5:7b")
                    if self.load_ollama_model(fallback):
                        logger.info(f"[FALLBACK] LM Studio → Ollama ({fallback})")
                        return self._generate_ollama(prompt, **kwargs)
                    raise RuntimeError(f"LM Studio failed and Ollama fallback unavailable: {e}")
            elif self.backend == "ollama":
                return self._generate_ollama(prompt, **kwargs)
            elif self.backend == "huggingface":
                return self._generate_huggingface(prompt, **kwargs)
            else:
                raise RuntimeError(f"Unknown backend: {self.backend}")
        except Exception as e:
            logger.error(f"[CRITIC_DEBUG] ModelLoader.generate() exception: {type(e).__name__}: {e}", exc_info=True)
            raise
    
    def _generate_ollama(self, prompt: str, **kwargs) -> str:
        """Generate using Ollama"""
        options = {
            'temperature': kwargs.get('temperature', self.config.model.temperature),
            'top_p': kwargs.get('top_p', self.config.model.top_p),
            'num_predict': kwargs.get('max_tokens', self.config.model.max_tokens),
        }
        
        response = self._ollama_client.generate(
            model=self.model,
            prompt=prompt,
            options=options
        )
        
        return response.response

    def _generate_gemini(self, prompt: str, **kwargs) -> str:
        """Generate using Google Gemini API with key rotation on failure."""
        from google import generativeai as genai

        temperature = kwargs.get('temperature', self.config.model.temperature)
        max_tokens = kwargs.get('max_tokens', self.config.model.max_tokens)

        gen_config = genai.types.GenerationConfig(
            temperature=float(temperature) if temperature else 0.6,
            max_output_tokens=int(max_tokens) if max_tokens else 2048,
        )

        pool = get_gemini_key_pool()
        last_error = None

        # Try with current key first, then rotate on failure
        for attempt in range(pool.total_keys):
            api_key = getattr(self, '_current_gemini_key', None) or pool.get_key()
            if attempt > 0:
                # Rotating: get a new key
                api_key = pool.get_key()
                genai.configure(api_key=api_key)
                self._gemini_model = genai.GenerativeModel(self.model)
                self._current_gemini_key = api_key

            try:
                response = self._gemini_model.generate_content(
                    prompt,
                    generation_config=gen_config,
                )
                if response and response.text:
                    pool.mark_success(api_key)
                    return response.text
                else:
                    pool.mark_failed(api_key)
                    logger.warning(f"Gemini returned empty response, rotating key...")
                    continue

            except Exception as e:
                last_error = e
                pool.mark_failed(api_key)
                masked = api_key[:10] + "..." + api_key[-4:] if api_key else "N/A"
                logger.warning(f"[KEY_ROTATE] Gemini key {masked} failed: {e}. Trying next...")
                continue

        # All keys exhausted
        logger.error(f"All Gemini keys exhausted during generation. Last error: {last_error}")
        raise RuntimeError(f"All Gemini keys failed. Last error: {last_error}")
    
    def _generate_huggingface(self, prompt: str, **kwargs) -> str:
        """Generate using HuggingFace"""
        inputs = self.tokenizer(prompt, return_tensors="pt")
        
        if self.device == "cuda":
            inputs = inputs.to("cuda")
        
        outputs = self.model.generate(
            **inputs,
            max_new_tokens=kwargs.get('max_tokens', self.config.model.max_tokens),
            temperature=kwargs.get('temperature', self.config.model.temperature),
            top_p=kwargs.get('top_p', self.config.model.top_p),
            do_sample=False,
        )
        
        generated_text = self.tokenizer.decode(outputs[0], skip_special_tokens=True)
        
        # Remove prompt from output
        if generated_text.startswith(prompt):
            generated_text = generated_text[len(prompt):].strip()
        
        return generated_text
    
    def unload(self):
        """Unload model and free memory"""
        if self.backend == "huggingface" and self.model is not None:
            del self.model
            del self.tokenizer
            if self.device == "cuda":
                torch.cuda.empty_cache()
        
        self.model = None
        self.tokenizer = None
        console.print("[yellow]Model unloaded[/yellow]")
        logger.info("Model unloaded")

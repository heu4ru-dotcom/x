"""
Gemini AI Client with Multi-Key Support and Automatic Failover

Integrates with CyberGuard-AI's key rotation system and the broader
Multi-Agent architecture for seamless AI analysis across security tasks.

Compatible with:
  - CyberGuard-AI agents (Critic, Scanner, Planner, etc.)
  - LatentMAS framework
  - Ollama fallback support
"""

import logging
import google.generativeai as genai
from google.api_core.exceptions import ResourceExhausted
from key_manager import GeminiKeyManager
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class GeminiClientError(Exception):
    """Custom exception for Gemini client errors"""
    pass


class AllKeysExhaustedError(GeminiClientError):
    """Raised when all API keys are exhausted or in cooldown"""
    pass


# ============================================================================
# Model Compatibility Validation
# ============================================================================

# Supported Gemini models as of February 2026
SUPPORTED_MODELS = {
    "gemini-2.0-flash": {"enabled": True, "description": "Fast model for quick analysis"},
    "gemini-2.0-pro": {"enabled": True, "description": "Advanced model for complex reasoning"},
}

# Deprecated models that will cause 404 errors
DEPRECATED_MODELS = {
    "gemini-1.5-flash": "Model not available in v1beta API - use gemini-2.0-flash",
    "gemini-1.5-pro": "Model not available in v1beta API - use gemini-2.0-pro",
}


def validate_model_name(model_name: str) -> Tuple[bool, str]:
    """
    Validate that the requested model is supported and available.
    
    Args:
        model_name: The model name to validate
    
    Returns:
        Tuple of (is_valid: bool, message: str)
    """
    if model_name in DEPRECATED_MODELS:
        return (False, f"❌ DEPRECATED: {DEPRECATED_MODELS[model_name]}")
    
    if model_name not in SUPPORTED_MODELS:
        available = ", ".join(SUPPORTED_MODELS.keys())
        return (False, f"❌ Model not supported. Available: {available}")
    
    if not SUPPORTED_MODELS[model_name]["enabled"]:
        return (False, f"❌ Model {model_name} is currently disabled")
    
    return (True, f"✓ Model {model_name} is available")


def safe_gemini_call(
    prompt: str,
    model_name: str = "gemini-2.0-flash",
    key_manager: Optional[GeminiKeyManager] = None,
    max_retries: Optional[int] = None,
    timeout: int = 60,
    temperature: float = 0.7,
    top_p: float = 0.9,
    top_k: int = 40
) -> Tuple[bool, str]:
    """
    Safely call Gemini API with automatic key rotation and failover.
    
    **Optimized for CyberGuard-AI Integration:**
    - Thread-safe (works with agents running in parallel)
    - Automatic key rotation on quota exhaustion (429)
    - Handles network timeouts gracefully
    - Logs all interactions for audit trails
    
    Args:
        prompt: The prompt to send to Gemini.
        model_name: The Gemini model (default: gemini-2.0-flash).
        key_manager: GeminiKeyManager instance. If None, creates new one.
        max_retries: Max retry attempts. Defaults to number of keys available.
        timeout: Request timeout in seconds (default: 60).
        temperature: Model temperature (0-2). Default: 0.7 for balanced analysis.
        top_p: Token sampling parameter (0-1). Default: 0.9.
        top_k: Token k-sampling. Default: 40.
    
    Returns:
        Tuple of (success: bool, result: str)
        - If successful: (True, generated_text)
        - If failed: (False, error_message)
    
    Raises:
        AllKeysExhaustedError: When all keys are exhausted/in cooldown.
        GeminiClientError: For other client-related errors.
    
    Example:
        >>> success, result = safe_gemini_call(
        ...     "Analyze this security vulnerability...",
        ...     model_name="gemini-2.0-flash"
        ... )
        >>> if success:
        ...     print(result)
    """
    if key_manager is None:
        key_manager = GeminiKeyManager()
    
    # Validate model name before making API calls
    is_valid, validation_msg = validate_model_name(model_name)
    if not is_valid:
        logger.error(f"[Gemini] Model validation failed: {validation_msg}")
        return (False, validation_msg)
    
    if max_retries is None:
        max_retries = len(key_manager.keys)
    
    attempt = 0
    last_error = None
    
    while attempt < max_retries:
        # Get next available key
        api_key = key_manager.get_key()
        
        if api_key is None:
            raise AllKeysExhaustedError(
                "All API keys are exhausted or in cooldown. "
                f"Key status: {key_manager.get_key_status()}"
            )
        
        try:
            # Configure Gemini with the current key
            genai.configure(api_key=api_key)
            
            # Initialize model with generation config
            model = genai.GenerativeModel(model_name)
            generation_config = genai.types.GenerationConfig(
                temperature=temperature,
                top_p=top_p,
                top_k=top_k,
                max_output_tokens=2048,
            )
            
            # Make the request with timeout
            response = model.generate_content(
                prompt,
                generation_config=generation_config,
                request_options={"timeout": timeout}
            )
            
            logger.info(f"[Gemini] ✓ Success with key {api_key[:12]}... | Model: {model_name}")
            return (True, response.text)
        
        except ResourceExhausted as e:
            # Key quota exhausted (429), mark it and try next key
            logger.warning(
                f"[Gemini] ⚠️  ResourceExhausted (429): {api_key[:12]}... "
                f"| Attempt {attempt + 1}/{max_retries}"
            )
            key_manager.mark_exhausted(api_key)
            last_error = f"ResourceExhausted: {str(e)}"
            attempt += 1
        
        except Exception as e:
            # Other error types - may be retryable or not
            error_type = type(e).__name__
            error_msg = str(e)
            
            # Some errors might be worth retrying (e.g., temporary network issues)
            if any(kw in error_msg.lower() for kw in ["deadline", "timeout", "temporarily", "unavailable"]):
                logger.warning(
                    f"[Gemini] ⏱️  Temporary error ({error_type}): {error_msg} "
                    f"| Attempt {attempt + 1}/{max_retries}"
                )
                attempt += 1
                last_error = f"{error_type}: {error_msg}"
            else:
                # Non-retryable error
                logger.error(f"[Gemini] ✗ Fatal error ({error_type}): {error_msg}")
                return (False, f"{error_type}: {error_msg}")
    
    # All retries exhausted
    logger.error(f"[Gemini] ✗ All {max_retries} retries exhausted. Last error: {last_error}")
    return (False, f"All retries exhausted. Last error: {last_error}")


def batch_gemini_call(
    prompts: list,
    model_name: str = "gemini-2.0-flash",
    key_manager: Optional[GeminiKeyManager] = None,
    stop_on_all_keys_exhausted: bool = False,
    temperature: float = 0.7,
    verbose: bool = True
) -> list:
    """
    Process multiple prompts with automatic failover and parallel-ready callbacks.
    
    **For CyberGuard-AI Multi-Agent Processing:**
    - Handles multiple security analysis prompts
    - Maintains state across batch for fair key distribution
    - Optional verbose logging for audit trails
    
    Args:
        prompts: List of prompts to process.
        model_name: The Gemini model to use.
        key_manager: GeminiKeyManager instance.
        stop_on_all_keys_exhausted: If True, raise error when all keys exhausted.
                                    If False, return partial results.
        temperature: Model temperature for consistency across batch.
        verbose: Enable detailed logging for each prompt.
    
    Returns:
        List of tuples (success: bool, result: str) for each prompt.
    
    Raises:
        AllKeysExhaustedError: If stop_on_all_keys_exhausted=True and all keys exhausted.
    
    Example:
        >>> prompts = [
        ...     "Analyze port 22 for vulnerabilities",
        ...     "Check for SQL injection risks"
        ... ]
        >>> results = batch_gemini_call(prompts, model_name="gemini-2.0-flash")
    """
    if key_manager is None:
        key_manager = GeminiKeyManager()
    
    results = []
    
    for i, prompt in enumerate(prompts):
        try:
            success, result = safe_gemini_call(
                prompt,
                model_name=model_name,
                key_manager=key_manager,
                temperature=temperature
            )
            results.append((success, result))
            
            if verbose:
                status = "✓ Success" if success else "✗ Failed"
                logger.info(f"[Batch] Prompt {i + 1}/{len(prompts)}: {status}")
        
        except AllKeysExhaustedError as e:
            if stop_on_all_keys_exhausted:
                raise
            results.append((False, str(e)))
            logger.error(f"[Batch] Prompt {i + 1}/{len(prompts)}: All keys exhausted")
    
    return results


def agent_gemini_analysis(
    task: str,
    task_context: str,
    model_name: str = "gemini-2.0-flash",
    key_manager: Optional[GeminiKeyManager] = None,
    agent_name: str = "SecurityAgent"
) -> str:
    """
    Dedicated interface for CyberGuard-AI agents (Critic, Scanner, Planner, etc.).
    
    **Purpose:**
    - Enables agents to leverage Gemini for advanced analysis
    - Handles key rotation transparently
    - Returns only the response text (compatible with agent pipelines)
    
    Args:
        task: The security task (e.g., "Vulnerability Analysis", "Evidence Review")
        task_context: Full context for the task (vulnerability data, scan results, etc.)
        model_name: Gemini model to use
        key_manager: GeminiKeyManager instance
        agent_name: Name of the calling agent (for logging/audit)
    
    Returns:
        The analysis text from Gemini, or an error message if all keys fail.
    
    Raises:
        AllKeysExhaustedError: When all keys are exhausted.
    
    Example (in a CyberGuard agent):
        >>> from gemini_client import agent_gemini_analysis
        >>> analysis = agent_gemini_analysis(
        ...     task="Evaluate Security Risks",
        ...     task_context=vulnerability_findings,
        ...     agent_name="CriticAgent"
        ... )
    """
    if key_manager is None:
        key_manager = GeminiKeyManager()
    
    system_prompt = (
        f"You are a {agent_name} in the CyberGuard-AI security system. "
        "Your role is to provide detailed, accurate, and actionable security analysis. "
        "Always cite your sources and provide evidence-based conclusions."
    )
    
    full_prompt = f"TASK: {task}\n\nCONTEXT:\n{task_context}\n\nSYSTEM:\n{system_prompt}"
    
    success, result = safe_gemini_call(
        full_prompt,
        model_name=model_name,
        key_manager=key_manager,
        temperature=0.5  # Lower temp for security analysis consistency
    )
    
    if success:
        logger.info(f"[{agent_name}] Analysis complete via Gemini")
        return result
    else:
        logger.error(f"[{agent_name}] Gemini analysis failed: {result}")
        # Return error wrapped for agent pipeline compatibility
        return f"[ERROR] {result}"


# ============================================================================
# CyberGuard-AI Integration Examples
# ============================================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    # Example 1: Single security analysis
    print("\n" + "=" * 60)
    print("Example 1: Single Security Analysis with Gemini")
    print("=" * 60)
    
    key_mgr = GeminiKeyManager()
    
    prompt = """
    Analyze this network scan result for security vulnerabilities:
    - Port 22 (SSH): OpenSSH 7.4 detected
    - Port 80 (HTTP): Apache 2.4.6 detected
    - Port 443 (HTTPS): nginx 1.14 detected
    - SQL injection payload in search: VULNERABLE
    
    Provide severity assessment and remediation steps.
    """
    
    success, analysis = safe_gemini_call(
        prompt,
        model_name="gemini-2.0-flash",
        key_manager=key_mgr
    )
    
    if success:
        print(f"✓ Analysis:\n{analysis[:300]}...\n")
    else:
        print(f"✗ Error: {analysis}\n")
    
    # Example 2: Agent-based analysis (simulating CriticAgent)
    print("=" * 60)
    print("Example 2: Agent-Style Analysis (CyberGuard-AI)")
    print("=" * 60)
    
    vulnerability_context = """
    Scanner reported: 3 critical vulnerabilities found
    - CVE-2024-1234: RCE in Apache Module
    - CVE-2024-5678: XSS in Web Application
    - CVE-2024-9999: SQL Injection in Login
    
    Evidence level: HIGH
    Confidence: 95%
    """
    
    result = agent_gemini_analysis(
        task="Validate and Prioritize Vulnerabilities",
        task_context=vulnerability_context,
        agent_name="CriticAgent",
        key_manager=key_mgr
    )
    print(f"Result: {result[:300]}...\n")
    
    # Example 3: Key status check
    print("=" * 60)
    print("Example 3: Key Manager Status")
    print("=" * 60)
    
    status = key_mgr.get_key_status()
    for key, info in status.items():
        available = "✓" if info["available"] else "✗"
        print(f"{available} Key {key[:10]}...: {info}")
    print()

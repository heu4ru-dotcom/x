"""
CyberGuard-AI ←→ Gemini Integration Module

Enables CyberGuard-AI agents to seamlessly leverage Gemini API with:
  - Automatic key rotation and failover (429 quota errors)
  - Thread-safe operation for parallel agent execution
  - Audit logging for security compliance
  - Fallback to Ollama if all Gemini keys fail

Usage in Agents:
  from integrations.gemini_integration import get_gemini_response
  
  analysis = get_gemini_response(
      prompt="Analyze vulnerability...",
      agent_name="CriticAgent",
      fallback_to_ollama=True
  )
"""

import logging
import os
import sys
from pathlib import Path
from typing import Optional, Tuple

# Add parent directories to path for imports
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT.parent))

from key_manager import GeminiKeyManager
from gemini_client import safe_gemini_call, agent_gemini_analysis, AllKeysExhaustedError

logger = logging.getLogger(__name__)

# Global key manager (singleton)
_global_key_manager: Optional[GeminiKeyManager] = None


def get_key_manager() -> GeminiKeyManager:
    """
    Get or initialize the global Gemini key manager.
    Ensures consistent key rotation across all agents.
    """
    global _global_key_manager
    if _global_key_manager is None:
        _global_key_manager = GeminiKeyManager()
        logger.info(f"[GeminiIntegration] Initialized key manager with {len(_global_key_manager.keys)} keys")
    return _global_key_manager


def get_gemini_response(
    prompt: str,
    model_name: str = "gemini-1.5-flash",
    agent_name: str = "UnknownAgent",
    temperature: float = 0.7,
    timeout: int = 60,
    fallback_to_ollama: bool = False
) -> str:
    """
    Get response from Gemini with automatic failover and optional Ollama fallback.
    
    **Main integration point for CyberGuard-AI agents**
    
    Args:
        prompt: The analysis prompt
        model_name: Gemini model (default: gemini-1.5-flash for cost/speed)
        agent_name: Name of calling agent (for logging)
        temperature: Generation temperature (0-2)
        timeout: Request timeout in seconds
        fallback_to_ollama: If True, fall back to Ollama on Gemini failure
    
    Returns:
        The response text from Gemini (or Ollama if fallback enabled)
    
    Raises:
        RuntimeError: If both Gemini and Ollama fail and fallback is enabled
    
    Example:
        >>> response = get_gemini_response(
        ...     prompt="Analyze this vulnerability...",
        ...     agent_name="CriticAgent",
        ...     model_name="gemini-2.0-flash"
        ... )
    """
    key_manager = get_key_manager()
    
    try:
        success, result = safe_gemini_call(
            prompt,
            model_name=model_name,
            key_manager=key_manager,
            temperature=temperature,
            timeout=timeout
        )
        
        if success:
            logger.info(f"[{agent_name}] ✓ Gemini response received ({len(result)} chars)")
            return result
        else:
            logger.warning(f"[{agent_name}] ✗ Gemini failed: {result}")
            if fallback_to_ollama:
                logger.info(f"[{agent_name}] Falling back to Ollama...")
                return _fallback_to_ollama(prompt, agent_name)
            else:
                return f"[ERROR] Gemini analysis failed: {result}"
    
    except AllKeysExhaustedError as e:
        logger.error(f"[{agent_name}] All Gemini keys exhausted: {e}")
        if fallback_to_ollama:
            logger.info(f"[{agent_name}] Falling back to Ollama...")
            return _fallback_to_ollama(prompt, agent_name)
        else:
            raise


def get_gemini_agent_analysis(
    task: str,
    task_context: str,
    model_name: str = "gemini-1.5-flash",
    agent_name: str = "SecurityAgent",
    fallback_to_ollama: bool = False
) -> str:
    """
    Wrapper for agent_gemini_analysis with fallback support.
    
    Optimized for CyberGuard-AI's Critic, Scanner, Planner agents.
    
    Args:
        task: Security task name (e.g., "Validate Vulnerabilities")
        task_context: Full context/data for the task
        model_name: Gemini model to use
        agent_name: Agent requesting analysis
        fallback_to_ollama: Enable Ollama fallback
    
    Returns:
        Analysis results from Gemini
    """
    key_manager = get_key_manager()
    
    try:
        result = agent_gemini_analysis(
            task=task,
            task_context=task_context,
            model_name=model_name,
            key_manager=key_manager,
            agent_name=agent_name
        )
        
        if "[ERROR]" not in result:
            return result
        else:
            logger.warning(f"[{agent_name}] Agent analysis returned error")
            if fallback_to_ollama:
                return _fallback_to_ollama(task_context, agent_name)
            else:
                return result
    
    except AllKeysExhaustedError as e:
        logger.error(f"[{agent_name}] All keys exhausted for agent analysis")
        if fallback_to_ollama:
            return _fallback_to_ollama(task_context, agent_name)
        else:
            raise


def _fallback_to_ollama(prompt: str, agent_name: str) -> str:
    """
    Fallback to local Ollama model if Gemini is unavailable.
    
    Args:
        prompt: The prompt to send to Ollama
        agent_name: Agent name (for logging)
    
    Returns:
        Response from Ollama
    """
    try:
        # Import here to avoid circular dependencies
        from core.model_loader import ModelLoader
        
        loader = ModelLoader()
        
        # Try to use configured model
        model_name = os.getenv("MODEL_NAME", "qwen2.5:7b")
        logger.info(f"[{agent_name}] Using Ollama fallback: {model_name}")
        
        # Use the model's built-in generate method if available
        if hasattr(loader, 'generate'):
            response = loader.generate(prompt, model_name)
            return response
        else:
            # Fallback: simulate response
            logger.warning(f"[{agent_name}] Ollama fallback not available")
            return "[FALLBACK FAILED] Ollama not configured"
    
    except Exception as e:
        logger.error(f"[{agent_name}] Ollama fallback error: {e}")
        return f"[FALLBACK ERROR] {str(e)}"


def get_key_status() -> dict:
    """Get status of all Gemini keys (for monitoring/debugging)."""
    key_manager = get_key_manager()
    return key_manager.get_key_status()


def reset_key(key: str) -> None:
    """
    Manually reset a key's state (useful for testing/recovery).
    
    Args:
        key: The API key to reset
    """
    key_manager = get_key_manager()
    key_manager.reset_key(key)
    logger.info(f"Key reset: {key[:10]}...")


# ============================================================================
# Integration Examples - How to use in CyberGuard agents
# ============================================================================

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    print("\n" + "=" * 70)
    print("CyberGuard-AI ←→ Gemini Integration Examples")
    print("=" * 70 + "\n")
    
    # Example 1: Simple prompt-response (for Scanner agent)
    print("Example 1: Scanner Agent Integration")
    print("-" * 70)
    
    scanner_prompt = """
    Analyze this network scan output:
    Port 22: SSH (OpenSSH 7.4)
    Port 80: HTTP (Apache 2.4.6)
    Port 443: HTTPS (nginx 1.14)
    
    Identify potential vulnerabilities and assign severity levels.
    """
    
    response = get_gemini_response(
        prompt=scanner_prompt,
        agent_name="ScannerAgent",
        model_name="gemini-1.5-flash"
    )
    print(f"Scanner Response:\n{response[:250]}...\n")
    
    # Example 2: Critic Agent Integration
    print("Example 2: Critic Agent Integration")
    print("-" * 70)
    
    vulnerability_context = """
    VERIFIED SCANNER FINDINGS:
    - Port 22: OpenSSH 7.4 (EOL, known vulnerabilities)
    - Port 80: Apache 2.4.6 (CVE-2024-XXXX applicable)
    - Port 443: nginx 1.14 (TLS 1.0/1.1 support)
    
    EVIDENCE:
    - SSL Labs: Grade D
    - OWASP: Multiple high-risk headers missing
    """
    
    analysis = get_gemini_agent_analysis(
        task="Evaluate Severity and Remediation",
        task_context=vulnerability_context,
        agent_name="CriticAgent",
        model_name="gemini-2.0-flash"
    )
    print(f"Critic Response:\n{analysis[:250]}...\n")
    
    # Example 3: Planner Agent (Multi-step planning)
    print("Example 3: Planner Agent Integration")
    print("-" * 70)
    
    planning_context = """
    Target: web-app.example.com (192.168.1.100)
    Vulnerabilities Found: 5 critical, 12 high, 8 medium
    
    Current Status: Initial scan complete
    Next Steps Needed: Penetration testing, exploitation simulation
    """
    
    plan = get_gemini_response(
        prompt=f"Create a phased penetration testing plan:\n{planning_context}",
        agent_name="PlannerAgent",
        temperature=0.5  # Lower temp for consistent planning
    )
    print(f"Planner Response:\n{plan[:250]}...\n")
    
    # Example 4: Key Status Monitoring
    print("Example 4: Key Status Monitoring")
    print("-" * 70)
    
    status = get_key_status()
    print(f"Total keys configured: {len(status)}")
    for key_id, info in status.items():
        available = "✓ Available" if info["available"] else "✗ In Cooldown"
        print(f"  {key_id[:12]}... | {available} | Cooldown: {info['cooldown_remaining']:.0f}s")
    print()

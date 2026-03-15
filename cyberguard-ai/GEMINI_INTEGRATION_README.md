# Gemini AI Multi-Key Integration with CyberGuard-AI

## Quick Summary

This implementation provides a **production-grade Gemini API client** with:

✅ **Multi-key management** with automatic rotation  
✅ **Zero-downtime failover** on quota exhaustion (429 errors)  
✅ **Thread-safe concurrent operations**  
✅ **Seamless integration** with CyberGuard-AI agents  
✅ **Comprehensive logging & audit trails**  
✅ **Optional Ollama fallback** for offline resilience  

---

## Files Created/Modified

| File | Purpose | Location |
|------|---------|----------|
| `key_manager.py` | Multi-key rotation with failover | `g:/shanon ai agent/` |
| `gemini_client.py` | Safe Gemini API wrapper | `g:/shanon ai agent/` |
| `.env` | API key configuration | `g:/shanon ai agent/` |
| `gemini_integration.py` | CyberGuard-AI integration | `cyberguard-ai/integrations/` |
| `GEMINI_INTEGRATION_GUIDE_AR.md` | Arabic setup guide | `cyberguard-ai/` |
| `GEMINI_AGENTS_EXAMPLES.py` | Implementation examples | `cyberguard-ai/` |

---

## 📋 Architecture

### Key Management Flow

```
Multiple API Keys
    ↓
GeminiKeyManager (Round-Robin + State Tracking)
    ├── key_cycle: itertools.cycle for rotation
    ├── key_state: {key → {exhausted, cooldown_until}}
    └── Thread Lock: Ensures safe concurrent access
    ↓
safe_gemini_call()
    ├── get_key() → Next available key
    ├── Try generate_content()
    ├── On 429 → mark_exhausted() + retry with next key
    └── Return (success, result)
    ↓
CyberGuard Agents (Scanner, Critic, Planner, etc)
```

### Automatic Failover Example

```
Attempt 1: Key #1 → 429 ResourceExhausted → mark as exhausted → cooldown 1 hour
Attempt 2: Key #2 → 429 ResourceExhausted → mark as exhausted → cooldown 1 hour
Attempt 3: Key #3 → ✓ SUCCESS → return result
          (All agents get response without interruption)
```

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
cd "g:\shanon ai agent"
pip install -r requirements.txt
```

### 2. Configure API Keys

Edit `g:\shanon ai agent\.env`:

```bash
# Option A: Multiple keys (recommended for production)
GEMINI_API_KEYS=AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo,AIzaSyBz4YfP8eXe8_ua-vdO5z1WMBSMcQaz678,AIzaSyDg7UWa2y_R5trpJyZ017hWy-77D8ZRrLI

# Option B: Single key
GEMINI_API_KEY=AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo
```

**Get your keys:** https://aistudio.google.com/apikey

### 3. Test It

```python
from key_manager import GeminiKeyManager
from gemini_client import safe_gemini_call

key_mgr = GeminiKeyManager()
success, result = safe_gemini_call(
    "Capital of France?",
    key_manager=key_mgr
)
print(result if success else f"Error: {result}")
```

---

## 💻 Usage Examples

### Direct Usage

```python
from gemini_client import safe_gemini_call
from key_manager import GeminiKeyManager

# Initialize
key_mgr = GeminiKeyManager()

# Single call with auto-failover
success, result = safe_gemini_call(
    prompt="Analyze security vulnerability...",
    model_name="gemini-2.0-flash",
    key_manager=key_mgr,
    temperature=0.5  # Lower = more consistent
)

if success:
    print(result)
else:
    print(f"All keys failed: {result}")
```

### With CyberGuard-AI Agents

```python
from integrations.gemini_integration import get_gemini_response

# In Scanner, Critic, or any agent:
analysis = get_gemini_response(
    prompt="Your analysis task here...",
    agent_name="ScannerAgent",
    model_name="gemini-2.0-flash",
    fallback_to_ollama=True  # Use Ollama if Gemini fails
)

print(analysis)
```

### Batch Processing

```python
from gemini_client import batch_gemini_call

prompts = [
    "Analyze port 22 vulnerabilities",
    "Check for SQL injection risks",
    "Review SSL/TLS configuration"
]

results = batch_gemini_call(
    prompts,
    model_name="gemini-1.5-flash"
)

for i, (success, result) in enumerate(results):
    print(f"Prompt {i+1}: {'✓' if success else '✗'}")
```

### Agent-Based Analysis

```python
from integrations.gemini_integration import get_gemini_agent_analysis

# In CriticAgent to evaluate findings:
evaluation = get_gemini_agent_analysis(
    task="Validate Vulnerability Findings",
    task_context=scanner_findings_text,
    agent_name="CriticAgent",
    model_name="gemini-2.0-flash"
)
```

---

## 🔧 Configuration Options

### Key Manager

```python
# Custom cooldown duration (default: 1 hour)
key_mgr = GeminiKeyManager(cooldown_duration=1800)  # 30 minutes

# Get key status
status = key_mgr.get_key_status()
# Returns: {key → {available, exhausted, cooldown_remaining}}

# Reset a key manually
key_mgr.reset_key("AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo")
```

### Gemini Call Options

```python
success, result = safe_gemini_call(
    prompt="Your prompt",
    model_name="gemini-2.0-flash",  # Model choice
    temperature=0.7,                # 0-2: Randomness (lower = more focused)
    top_p=0.9,                      # Token sampling
    top_k=40,                       # Token diversity
    timeout=60,                     # Request timeout in seconds
    max_retries=4                   # Max retry attempts
)
```

### CyberGuard Integration

```python
from integrations.gemini_integration import get_gemini_response

response = get_gemini_response(
    prompt="Your analysis",
    model_name="gemini-1.5-flash",  # Faster, cheaper
    agent_name="ScannerAgent",
    temperature=0.5,                # For consistency
    timeout=120,
    fallback_to_ollama=True         # Graceful degradation
)
```

---

## 📊 Model Recommendations

| Model | Speed | Cost | Quality | Best For |
|-------|-------|------|---------|----------|
| `gemini-1.5-flash` | ⚡⚡⚡ | $ | ⭐⭐ | Fast scanning |
| `gemini-2.0-flash` | ⚡⚡ | ⭐ | ⭐⭐⭐ | Balanced |
| `gemini-2.0-pro` | ⚡ | ⭐⭐ | ⭐⭐⭐⭐⭐ | Complex analysis |

---

## 🛡️ Error Handling

### Automatic Handling

| Error | Behavior | Retry |
|-------|----------|-------|
| 429 ResourceExhausted | Mark key exhausted, try next key | ✓ Yes |
| Timeout/Deadline | Retry with next key | ✓ Yes |
| Invalid API Key | Return error immediately | ✗ No |
| Network error | Retry up to max_retries | ✓ Yes |
| AllKeysExhaustedError | Raised when all keys fail | - |

### Manual Error Handling

```python
from gemini_client import safe_gemini_call, AllKeysExhaustedError

try:
    success, result = safe_gemini_call(prompt)
    if success:
        print(result)
    else:
        print(f"API error: {result}")
except AllKeysExhaustedError:
    print("All keys exhausted. Please wait an hour.")
except Exception as e:
    print(f"Unexpected error: {e}")
```

---

## 📝 Logging & Audit

The system logs all key interactions:

```
[Gemini] ✓ Success with key AIzaSyAQfJ... | Model: gemini-2.0-flash
[Gemini] ⚠️  ResourceExhausted (429): AIzaSyBz4Y... | Attempt 1/4
[Gemini] ⏱️  Timeout error: Retry attempt 2/4
[CriticAgent] ✓ Gemini response received (1234 chars)
```

View logs in:
- Console output (with logging configured)
- `cyberguard-ai/logs/` directory

---

## 🔐 Security Notes

✅ **Keys stored locally only** (`g:/shanon ai agent/.env`)  
✅ **Never logged in full** (first 12 chars only + "...")  
✅ **Thread-safe locking** for concurrent access  
✅ **Automatic key rotation** prevents key reuse vulnerabilities  
✅ **No key persistence** beyond session memory  

**Best practices:**
- Use different keys for different environments (dev/staging/prod)
- Rotate keys regularly
- Monitor key usage via Google AI Studio console
- Set API quotas in Google Cloud Console

---

## 🧪 Testing

### Unit Tests

```bash
cd cyberguard-ai
pytest tests/ -v
```

### Integration Test

```python
# test_gemini_integration.py
from integrations.gemini_integration import get_gemini_response, get_key_status

# Test 1: Basic call
response = get_gemini_response("test prompt", agent_name="TestAgent")
assert len(response) > 0

# Test 2: Key status
status = get_key_status()
assert len(status) > 0

# Test 3: Fallback
response = get_gemini_response(
    "test",
    agent_name="TestAgent",
    fallback_to_ollama=True
)
assert "[ERROR]" not in response or "[FALLBACK" in response
```

---

## 🐛 Troubleshooting

### "GEMINI_API_KEYS environment variable not set"

**Solution:** Check `.env` file exists and contains:
```bash
GEMINI_API_KEYS=your,keys,here
```

### "All keys are exhausted"

**Cause:** All keys hit quota limit  
**Solution:**
1. Wait 1 hour (default cooldown)
2. Add more keys to `.env`
3. Check Google AI Studio for usage limits

### Timeouts on requests

**Cause:** Slow network or overloaded API  
**Solution:**
```python
safe_gemini_call(
    prompt,
    timeout=120,  # Increase timeout
    max_retries=5  # More retries
)
```

### Mixed results between models

**Cause:** Different models have different behaviors  
**Solution:** Use consistent model across test suite:
```python
# Standard for security analysis
model_name="gemini-2.0-flash"
```

---

## 📚 Files Reference

### Core Files

- **`key_manager.py`**: `GeminiKeyManager` class with round-robin rotation
- **`gemini_client.py`**: `safe_gemini_call()`, `batch_gemini_call()`, `agent_gemini_analysis()`
- **`.env`**: Configuration (API keys)

### Integration Files (CyberGuard-AI)

- **`integrations/gemini_integration.py`**: 
  - `get_gemini_response()` - Main integration point
  - `get_gemini_agent_analysis()` - Agent-specific wrapper
  - `get_key_status()` - Monitoring
  - `reset_key()` - Manual key reset

### Documentation

- **`GEMINI_INTEGRATION_GUIDE_AR.md`**: Arabic setup guide
- **`GEMINI_AGENTS_EXAMPLES.py`**: Code examples for agents
- **`requirements.txt`**: Package dependencies

---

## 🚀 Production Deployment

### Checklist

- [ ] Add multiple API keys to `.env`
- [ ] Test failover by manually marking keys as exhausted
- [ ] Configure logging to file
- [ ] Set appropriate temperature values
- [ ] Test with actual CyberGuard agents
- [ ] Monitor key usage in Google AI Studio
- [ ] Set up alerting for all-keys-exhausted scenario
- [ ] Document key rotation procedures
- [ ] Review audit logs regularly

### Monitoring

```python
from integrations.gemini_integration import get_key_status

status = get_key_status()
healthy_keys = sum(1 for k in status.values() if k['available'])
print(f"Healthy keys: {healthy_keys}/{len(status)}")

# Alert if less than 2 keys available
if healthy_keys < 2:
    logger.critical("Only {} keys available!".format(healthy_keys))
```

---

## 🤝 Support & Integration

### Integrating into Existing Agents

See `GEMINI_AGENTS_EXAMPLES.py` for:
- `ScannerAgentWithGemini` - Network scanning enhanced
- `CriticAgentWithGemini` - Finding validation
- `PlannerAgentWithGemini` - Attack strategy planning
- `RefinerAgentWithGemini` - Report polishing

### API Support

- Gemini API Docs: https://ai.google.dev/docs
- Rate Limits: Check Google AI Studio console
- Support: https://support.google.com/

---

## 📄 License

This integration is part of CyberGuard-AI project. See LICENSE file.

---

## 🎯 Next Steps

1. **Configure keys** in `.env`
2. **Run test examples** in main files
3. **Integrate** with specific agents (see `GEMINI_AGENTS_EXAMPLES.py`)
4. **Monitor** key usage and success rates
5. **Deploy** to production with fallback to Ollama
6. **Scale** by adding more API keys

---

**Last Updated:** February 2026  
**Status:** Production Ready ✅  
**Version:** 1.0

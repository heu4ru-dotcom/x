"""Quick pre-flight check before starting the server."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

errors = []

# 1. Config / .env
print("=== 1. Environment Config ===")
try:
    from core.config import load_env, settings
    load_env()
    print("  .env loaded OK")
    sk = settings.get("SECRET_KEY", "")
    print(f"  SECRET_KEY set: {bool(sk)}")
except Exception as e:
    errors.append(f"Config: {e}")
    print(f"  ERROR: {e}")

# 2. Key dependencies
print("=== 2. Dependencies ===")
deps = ["fastapi", "uvicorn", "pydantic", "jinja2", "aiofiles"]
for dep in deps:
    try:
        __import__(dep)
        print(f"  {dep}: OK")
    except ImportError:
        errors.append(f"Missing: {dep}")
        print(f"  {dep}: MISSING")

# 3. Database
print("=== 3. Database ===")
try:
    from storage.database import get_db
    db = get_db()
    print(f"  Database: OK")
except Exception as e:
    errors.append(f"Database: {e}")
    print(f"  ERROR: {e}")

# 4. Auth module
print("=== 4. Auth ===")
try:
    from core.auth import verify_session_token
    print("  Auth module: OK")
except Exception as e:
    errors.append(f"Auth: {e}")
    print(f"  ERROR: {e}")

# 5. Port check
print("=== 5. Port 8000 ===")
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
result = sock.connect_ex(('127.0.0.1', 8000))
sock.close()
if result == 0:
    errors.append("Port 8000 already in use")
    print("  Port 8000: IN USE")
else:
    print("  Port 8000: AVAILABLE")

# 6. Templates
print("=== 6. Templates ===")
template_dir = os.path.join(os.path.dirname(__file__), "ui", "web", "templates")
if os.path.isdir(template_dir):
    templates = os.listdir(template_dir)
    print(f"  Templates found: {len(templates)} ({', '.join(templates[:5])})")
else:
    errors.append("Templates directory missing")
    print("  ERROR: templates dir missing")

# Summary
print(f"\n{'='*50}")
if errors:
    print(f"ISSUES FOUND ({len(errors)}):")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("ALL PRE-FLIGHT CHECKS PASSED — Ready to start")

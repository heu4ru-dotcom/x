"""
Test script for DockerRuntime and Security Tools.
Supports both minimal (cyberguard-kali) and full (cyberguard-kali-full) images.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from runtimes.docker_runtime import get_docker_runtime, get_full_docker_runtime
from core.tools import get_nmap, get_nikto


# ======================================================================
# Minimal-image tests (original)
# ======================================================================
def test_docker_and_tools():
    print("=" * 60)
    print("  CyberGuard-AI Docker & Tools Verification  (Minimal)")
    print("=" * 60)

    runtime = get_docker_runtime()

    # 1. Check Docker availability
    print("\n[Step 1] Checking Docker availability...")
    if runtime.is_available():
        print("SUCCESS: Docker is running and accessible.")
    else:
        print("ERROR: Docker is NOT accessible. Ensure Docker Desktop is running.")
        return

    # 2. Check image exists
    print("\n[Step 2] Checking minimal image exists...")
    if runtime.image_exists():
        print(f"SUCCESS: Image '{runtime.image_name}' found.")
    else:
        print(f"WARNING: Image '{runtime.image_name}' not found. Build it first.")
        return

    # 3. Test Nmap execution
    print("\n[Step 3] Testing Nmap execution in Kali container...")
    nmap = get_nmap()
    result = nmap.scan("localhost", args="-p 80")

    if result["success"]:
        print("SUCCESS: Nmap executed successfully.")
        print("-" * 40)
        print(result["output"][:500])
        print("-" * 40)
    else:
        print(f"ERROR: Nmap execution failed: {result['error']}")

    # 4. Test Nikto help (faster than a real scan)
    print("\n[Step 4] Testing Nikto help command...")
    nikto = get_nikto()
    result = nikto.run("nikto -H")

    if result["success"]:
        print("SUCCESS: Nikto executed successfully.")
    else:
        print(f"ERROR: Nikto execution failed: {result['error']}")

    print("\n" + "=" * 60)
    print("  Minimal Image Verification Completed!")
    print("=" * 60)


# ======================================================================
# Full-image tests
# ======================================================================
FULL_IMAGE_TOOLS = [
    "nmap", "nikto", "sqlmap", "dirb", "searchsploit",
    "hydra", "john", "setoolkit", "wpscan",
    "enum4linux", "smbclient", "netcat", "socat", "tcpdump",
]

def test_full_image():
    print("\n" + "=" * 60)
    print("  CyberGuard-AI Docker Verification  (Full Image)")
    print("=" * 60)

    runtime = get_full_docker_runtime()

    # 1. Docker check
    print("\n[Step 1] Checking Docker availability...")
    if not runtime.is_available():
        print("ERROR: Docker is NOT accessible.")
        return

    print("SUCCESS: Docker is running.")

    # 2. Image check
    print("\n[Step 2] Checking full image exists...")
    if not runtime.image_exists():
        print(f"SKIP: Image '{runtime.image_name}' not found.")
        print("       Build it with:  .\\scripts\\build_kali_full.ps1")
        return

    print(f"SUCCESS: Image '{runtime.image_name}' found.")

    # 3. List available tools
    print("\n[Step 3] Checking installed tools...")
    result = runtime.list_installed_tools()
    if result["success"]:
        print(result["output"])
    else:
        print(f"ERROR: Could not list tools: {result['error']}")

    # 4. Quick Nmap scan as a smoke test
    print("\n[Step 4] Smoke test — nmap --version...")
    result = runtime.run_command("nmap --version")
    if result["success"]:
        print("SUCCESS: Nmap version output:")
        print(result["output"][:300])
    else:
        print(f"ERROR: {result['error']}")

    print("\n" + "=" * 60)
    print("  Full Image Verification Completed!")
    print("=" * 60)


# ======================================================================
# Entry point
# ======================================================================
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberGuard-AI Docker Test Suite")
    parser.add_argument(
        "--full", action="store_true",
        help="Also run the full-image tests (requires cyberguard-kali-full)."
    )
    args = parser.parse_args()

    test_docker_and_tools()

    if args.full:
        test_full_image()

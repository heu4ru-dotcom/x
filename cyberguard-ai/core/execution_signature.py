import hashlib
import json
import os
import sys
from typing import List, Dict, Tuple
from pathlib import Path

# Files to protect execution integrity
PROTECTED_FILES = [
    "scripts/run_evidence_scan.py",
    "core/install_gate.py",
    "runtimes/docker_runtime.py",
    "core/latent_mas.py",
    "core/cache_manager.py",
    "core/async_discovery.py",
    "core/advanced_reasoning.py",
    "core/model_loader.py",
    "core/discovery_orchestrator.py",
    "core/playwright_worker.py",
    "core/sqlmap_professional.py",  # v7.0: Professional SQLMap module
    "agents/scanner.py",
    "agents/critic_v3_enhancements.py"
]

def get_base_dir() -> Path:
    # Assuming this runs from project root or inside core
    # Simple heuristic: find where 'core' is relative to this file
    return Path(__file__).resolve().parent.parent

def compute_file_hash(filepath: Path) -> str:
    """Compute SHA256 of a file, normalizing newlines."""
    if not filepath.exists():
        return "MISSING"
    
    with open(filepath, 'rb') as f:
        content = f.read()
    
    # Normalize line endings to avoid git crlf issues on windows/linux matching
    content = content.replace(b'\r\n', b'\n')
    
    return hashlib.sha256(content).hexdigest()

def compute_pipeline_signature() -> Dict[str, str]:
    """Compute current signature of the pipeline."""
    base_dir = get_base_dir()
    signatures = {}
    
    for rel_path in PROTECTED_FILES:
        full_path = base_dir / rel_path
        signatures[rel_path] = compute_file_hash(full_path)
        
    return signatures

def get_signature_file_path() -> Path:
    base_dir = get_base_dir()
    # Storing in config dir
    return base_dir / "config" / "execution_signature.json"

def verify_integrity() -> Tuple[bool, str]:
    """
    Verify if current code matches the stored secure boot signature.
    Returns (verified, reason)
    """
    sig_path = get_signature_file_path()
    
    if not sig_path.exists():
         return False, "SIGNATURE_FILE_MISSING: Run with CG_SECURE_BOOT_ADMIN=1 to create initial signature."
         
    try:
        with open(sig_path, 'r') as f:
            stored_data = json.load(f)
    except Exception as e:
        return False, f"SIGNATURE_READ_ERROR: {e}"
        
    current_sigs = compute_pipeline_signature()
    stored_sigs = stored_data.get("signatures", {})
    
    # Check all protected files
    for fpath, stored_hash in stored_sigs.items():
        current_hash = current_sigs.get(fpath)
        if current_hash != stored_hash:
            return False, (
                f"HASH_MISMATCH: {fpath}\n"
                f"  Expected: {stored_hash[:16]}...\n"
                f"  Current:  {current_hash[:16] if current_hash else 'MISSING'}...\n"
                f"  Fix: set CG_SECURE_BOOT_ADMIN=1 && python -c "
                f"\"from core.execution_signature import update_signature; update_signature()\""
            )
            
    return True, "VERIFIED"


def update_signature():
    """Update execution_signature.json with current code state."""
    # START ADMIN CHECK
    # User requirement: --internal-lab AND ENV variable CG_SECURE_BOOT_ADMIN=1
    # We assume usage of this function is gated by the caller (run_evidence_scan)
    # but we can double check env here.
    
    admin_env = os.environ.get("CG_SECURE_BOOT_ADMIN", "0")
    if admin_env != "1":
        raise PermissionError("Secure Boot Update denied: Missing CG_SECURE_BOOT_ADMIN=1")
        
    signatures = compute_pipeline_signature()
    
    data = {
        "version": "v1",
        "timestamp": os.environ.get("BUILD_TIMESTAMP", ""),
        "signatures": signatures
    }
    
    sig_path = get_signature_file_path()
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(sig_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4)
        
    return True

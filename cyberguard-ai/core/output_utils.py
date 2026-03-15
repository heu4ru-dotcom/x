import os
import json
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class OutputWriter:
    """
    Handles persistence of tool outputs and execution metadata.
    """
    def __init__(self, base_dir: str):
        self.base_dir = base_dir
        self.raw_dir = os.path.join(base_dir, "raw_outputs")
        self.logs_dir = os.path.join(base_dir, "logs")
        self.execution_details_path = os.path.join(base_dir, "docker_execution_details.json")
        
        # Ensure directories exist
        os.makedirs(self.raw_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)
        
        self.execution_history: List[Dict[str, Any]] = []

    def save_tool_output(self, result: Dict[str, Any], step_name: str):
        """
        Saves stdout/stderr and updates execution history.
        """
        meta = result.get("metadata", {})
        tool = meta.get("tool", "unknown")
        
        # 1. Save stdout
        stdout_path = os.path.join(self.raw_dir, f"{tool}_{step_name}_stdout.txt")
        with open(stdout_path, "w", encoding="utf-8") as f:
            f.write(meta.get("stdout", ""))
            
        # 2. Save stderr if it exists
        stderr_content = meta.get("stderr", "")
        if stderr_content:
            stderr_path = os.path.join(self.raw_dir, f"{tool}_{step_name}_stderr.txt")
            with open(stderr_path, "w", encoding="utf-8") as f:
                f.write(stderr_content)
                
        # 3. Update execution history (without raw blobs for JSON brevity)
        history_item = meta.copy()
        history_item.pop("stdout", None)
        history_item.pop("stderr", None)
        history_item["step_name"] = step_name
        history_item["stdout_path"] = f"raw_outputs/{os.path.basename(stdout_path)}"
        if stderr_content:
            history_item["stderr_path"] = f"raw_outputs/{tool}_{step_name}_stderr.txt"
            
        self.execution_history.append(history_item)
        
        # 4. Flush execution details to disk
        with open(self.execution_details_path, "w", encoding="utf-8") as f:
            json.dump(self.execution_history, f, indent=4)
            
        logger.info(f"Persisted output for {tool} (Step: {step_name})")

def create_output_writer(base_dir: Optional[str] = None, scan_id: str = None) -> OutputWriter:
    """Factory for OutputWriter."""
    if base_dir is None:
        import uuid
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        sid = (scan_id or uuid.uuid4().hex)[:8]
        base_dir = os.path.join("evidence_packs", f"evidence_pack_{timestamp}__scan_{sid}")
    return OutputWriter(base_dir)

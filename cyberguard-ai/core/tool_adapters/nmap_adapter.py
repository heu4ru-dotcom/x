import re
import os
from typing import Dict, Any, List, Set
from core.tool_adapters.base import ToolAdapter

class NmapAdapter(ToolAdapter):
    """
    Standard adapter for Nmap.
    Emits PORT_OPEN observations for open TCP ports.
    """

    @property
    def name(self) -> str:
        return "nmap"

    def prepare(self, context: Dict[str, Any]) -> Dict[str, Any]:
        target = context.get("target", "")
        # Preserving existing logic: -sT -T4 (balanced)
        # We don't change command semantics
        return {
            "command": f"nmap -sT -Pn -F {target}",
            "metadata": {"tool": "nmap", "target": target}
        }

    def execute(self, runtime, prepared: Dict[str, Any]) -> Dict[str, Any]:
        # Execution is handled by the caller (tools.py SecurityTool.run)
        # But adapter provides the logic if needed.
        pass

    def parse(self, pack_dir: str, raw_path: str, stdout: str) -> List[Dict[str, Any]]:
        observations = []
        # Normalize line endings to match what load_raw_content does:
        # \r\r\n (Docker) -> \n, then \r\n -> \n, then stray \r -> \n
        normalized = stdout.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
        lines = normalized.split("\n")
        from core.observations import ObservationType, create_observation

        # Pattern: 80/tcp open  http
        # We match on the stripped line for detection, but extract the EXACT original line for verbatim
        port_pattern = re.compile(r"^(\d+)/tcp\s+open\b")
        
        for i, line in enumerate(lines):
            # No strip() to ensure we match exactly what starts the line
            match = port_pattern.match(line)
            if match:
                port = int(match.group(1))
                # verbatim_text is already clean since we normalized before splitting
                verbatim_text = line
                
                obs = create_observation(
                    ObservationType.PORT_OPEN,
                    subject=f"port:{port}",
                    key="port_status",
                    value="open",
                    file_path=raw_path,
                    line_start=i + 1,
                    line_end=i + 1,
                    meta={
                        "verbatim_text": verbatim_text, 
                        "protocol": "tcp",
                        "normalized_summary": f"Open Port: {port}"
                    }
                )
                if obs:
                    observations.append(obs)
        return observations


    def supported_observation_types(self) -> Set[str]:
        return {"PORT_OPEN"}

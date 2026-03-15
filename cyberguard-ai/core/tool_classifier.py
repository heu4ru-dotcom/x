
import re
from enum import Enum
from typing import Tuple, Dict

class ToolCategory(Enum):
    PASSIVE = "passive"
    SEMI_INTRUSIVE = "semi_intrusive"
    OFFENSIVE = "offensive"
    UNKNOWN = "unknown"

class ToolRiskClassifier:
    """
    Classifies security tools based on their inherent risk and intrusiveness.
    Used by Production Guard to enforce Red Team authorization boundaries.
    """
    
    # 1. Passive / Low Risk (Always Allowed in Dev/Int, often in Prod)
    # Information gathering without exploitation or heavy scanning.
    PASSIVE_TOOLS = {
        "curl", "wget", "echo", "cat", "grep", "whois", "dig", "nslookup",
        "python3", "python", "ls", "pwd", "git", "go", "pip", "apt-get", "dpkg"
    }

    # 2. Semi-Intrusive (Allowed in Internal Lab, Restricted in Prod)
    # Active scanning but typically non-destructive.
    SEMI_INTRUSIVE_TOOLS = {
        "nmap", "nikto", "dirb", "gobuster", "wpscan", "whatweb", "nuclei"
    }

    # 3. Offensive / High Risk (Strict Authorization Required)
    # Exploitation, bruteforcing, heavy fuzzing.
    OFFENSIVE_TOOLS = {
        "sqlmap", "hydra", "john", "hashcat", "metasploit", "msfconsole", 
        "searchsploit", "aircrack-ng", "commix", "impacket", "responder"
    }

    @staticmethod
    def classify_command(command: str) -> Tuple[ToolCategory, str]:
        """
        Analyze a command string to determine its risk category.
        Returns (Category, Reason/ToolName).
        """
        cmd_stripped = command.strip()
        if not cmd_stripped:
             return ToolCategory.UNKNOWN, "empty"
             
        # Extract binary name (first token)
        # Handle cases like "python3 -m pip" or "apt-get install"
        parts = cmd_stripped.split()
        binary = parts[0]
        
        # Normalize binary name (e.g. /usr/bin/nmap -> nmap)
        if "/" in binary:
            binary = binary.split("/")[-1]
            
        # Check explicit sets
        if binary in ToolRiskClassifier.OFFENSIVE_TOOLS:
            return ToolCategory.OFFENSIVE, binary
            
        if binary in ToolRiskClassifier.SEMI_INTRUSIVE_TOOLS:
            return ToolCategory.SEMI_INTRUSIVE, binary
            
        if binary in ToolRiskClassifier.PASSIVE_TOOLS:
            return ToolCategory.PASSIVE, binary
            
        # Heuristic: Check for known offensive substrings in command if binary is generic
        # e.g. "python3 sqlmap.py"
        lower_cmd = cmd_stripped.lower()
        if "sqlmap" in lower_cmd:
             return ToolCategory.OFFENSIVE, "sqlmap_script"
        if "exploit" in lower_cmd:
             return ToolCategory.OFFENSIVE, "exploit_keyword"
             
        # HEURISTIC: Install commands are categorized as PASSIVE for risk purposes
        # (The InstallGate handles the authorization for installation itself)
        if binary in ["apt-get", "pip", "go"] or "install" in parts:
             return ToolCategory.PASSIVE, "installer"

        # Default to Semi-Intrusive for unknown tools in a security context context?
        # Or Unknown? Safe to default to OFFENSIVE for "Default Deny" in Prod.
        # But here we return UNKNOWN and let Policy decide.
        return ToolCategory.UNKNOWN, binary

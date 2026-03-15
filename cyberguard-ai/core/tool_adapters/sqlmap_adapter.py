import re
import os
import logging
from typing import Dict, Any, List, Set
from core.tool_adapters.base import ToolAdapter
from core.observations import ObservationType, create_observation

logger = logging.getLogger(__name__)

# ANSI escape code stripper
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


class SqlmapAdapter(ToolAdapter):
    """
    Standard adapter for sqlmap.
    Extracts injectable parameters, payloads, and DBMS information.
    v3: Robust extraction — always emits at least one observation.
        Adds heuristic failure, WAF/protection, and info detection.
        Logs SQLMAP_ADAPTER_STATS after every parse.
    """

    @property
    def name(self) -> str:
        return "sqlmap"

    def prepare(self, context: Dict[str, Any]) -> Dict[str, Any]:
        target = context.get("target", "")
        args = context.get("args", "--batch --random-agent")
        return {
            "command": f"sqlmap -u {target} {args}",
            "metadata": {"tool": "sqlmap", "target": target}
        }

    def execute(self, runtime, prepared: Dict[str, Any]) -> Dict[str, Any]:
        # Implementation handled by SecurityTool.run
        pass

    def parse(self, pack_dir: str, raw_path: str, stdout: str) -> List[Dict[str, Any]]:
        observations = []
        # Strip ANSI escape codes before parsing (Docker adds color codes)
        clean_stdout = _ANSI_RE.sub("", stdout)
        lines = clean_stdout.splitlines()
        # Use raw_path as-is (already relative, e.g. "raw_outputs/sqlmap_0.txt")
        # Do NOT use os.path.basename() — validator needs the full relative path
        file_ref = raw_path

        # Stats counters
        stats = {"positive": 0, "negative": 0, "info": 0, "warning": 0}

        # ---------------------------------------------------------------
        # Regex Patterns
        # ---------------------------------------------------------------

        # 1. Parameter detection: "Parameter: id (GET)"
        param_pattern = re.compile(r"Parameter:\s+([^\s(]+)\s+\(([^)]+)\)")

        # 2. Type/Payload detection
        type_pattern    = re.compile(r"Type:\s+(.+)")
        payload_pattern = re.compile(r"Payload:\s+(.+)")

        # 3. DBMS Fingerprint: "the back-end DBMS is MySQL"
        dbms_pattern = re.compile(r"the back-end DBMS is ([^\r\n.]+)", re.I)

        # 4. Negative results (expanded)
        negative_patterns = [
            re.compile(r"(all parameters are not injectable|is not injectable)", re.I),
            re.compile(r"(does not seem injectable)", re.I),
            re.compile(r"(all tested parameters appear to be not injectable)", re.I),
            re.compile(r"(heuristic.*test.*shows.*that.*parameter)", re.I),
        ]

        # 5. Protection / anomaly patterns
        protection_patterns = [
            re.compile(r"(WAF/IPS)", re.I),
            re.compile(r"(403\s+Forbidden|HTTP\s+error\s+code\s*:\s*403)", re.I),
            re.compile(r"(302\s+redirect|got\s+a\s+302\s+redirect)", re.I),
            re.compile(r"(connection timed out|connection refused)", re.I),
        ]

        # 6. Info patterns (DBMS info even without injection)
        info_patterns = [
            re.compile(r"(back-end DBMS:\s*.+)", re.I),
            re.compile(r"(web server operating system:\s*.+)", re.I),
            re.compile(r"(web application technology:\s*.+)", re.I),
        ]

        current_param = None
        current_type = None
        has_positive = False

        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                continue

            # DBMS Fingerprint
            dbms_match = dbms_pattern.search(stripped)
            if dbms_match:
                obs = create_observation(
                    ObservationType.DBMS_FINGERPRINT,
                    subject="sqlmap_scan",
                    key="dbms",
                    value=dbms_match.group(1).strip(),
                    file_path=file_ref,
                    line_start=i + 1,
                    line_end=i + 1,
                    meta={"content": stripped}
                )
                if obs:
                    observations.append(obs)
                    stats["info"] += 1

            # Parameter
            param_match = param_pattern.search(stripped)
            if param_match:
                current_param = param_match.group(1)
                has_positive = True
                obs = create_observation(
                    ObservationType.VULNERABLE_PARAMETER,
                    subject="sqlmap_scan",
                    key="parameter",
                    value=f"{current_param} ({param_match.group(2)})",
                    file_path=file_ref,
                    line_start=i + 1,
                    line_end=i + 1,
                    meta={"parameter": current_param, "method": param_match.group(2), "content": stripped}
                )
                if obs:
                    observations.append(obs)
                    stats["positive"] += 1
                continue

            # Type
            type_match = type_pattern.search(stripped)
            if type_match:
                current_type = type_match.group(1).strip()
                continue

            # Payload
            payload_match = payload_pattern.search(stripped)
            if payload_match and current_param:
                obs = create_observation(
                    ObservationType.SQL_INJECTION_PAYLOAD,
                    subject="sqlmap_scan",
                    key="payload",
                    value=payload_match.group(1).strip(),
                    file_path=file_ref,
                    line_start=i + 1,
                    line_end=i + 1,
                    meta={"parameter": current_param, "type": current_type or "Unknown", "content": stripped}
                )
                if obs:
                    observations.append(obs)
                    stats["positive"] += 1
                continue

            # Negative Findings (expanded)
            for neg_re in negative_patterns:
                neg_match = neg_re.search(stripped)
                if neg_match:
                    obs = create_observation(
                        ObservationType.SQLMAP_RESULT_NEGATIVE,
                        subject="sqlmap_scan",
                        key="negative",
                        value=neg_match.group(1).strip(),
                        file_path=file_ref,
                        line_start=i + 1,
                        line_end=i + 1,
                        meta={"content": stripped}
                    )
                    if obs:
                        observations.append(obs)
                        stats["negative"] += 1
                    break  # only one match per line

            # Protection / anomaly
            for prot_re in protection_patterns:
                prot_match = prot_re.search(stripped)
                if prot_match:
                    obs = create_observation(
                        ObservationType.SQLMAP_RUNTIME_WARNING,
                        subject="sqlmap_scan",
                        key="protection",
                        value=prot_match.group(1).strip(),
                        file_path=file_ref,
                        line_start=i + 1,
                        line_end=i + 1,
                        meta={"content": stripped}
                    )
                    if obs:
                        observations.append(obs)
                        stats["warning"] += 1
                    break

            # Info patterns
            for info_re in info_patterns:
                info_match = info_re.search(stripped)
                if info_match:
                    obs = create_observation(
                        ObservationType.SQLMAP_INFO,
                        subject="sqlmap_scan",
                        key="info",
                        value=info_match.group(1).strip(),
                        file_path=file_ref,
                        line_start=i + 1,
                        line_end=i + 1,
                        meta={"content": stripped}
                    )
                    if obs:
                        observations.append(obs)
                        stats["info"] += 1
                    break

        # Emit summary positive observation if we found injectable params
        if has_positive:
            obs = create_observation(
                ObservationType.SQLMAP_RESULT_POSITIVE,
                subject="sqlmap_scan",
                key="summary",
                value=f"Found {stats['positive']} injectable parameter(s)/payload(s)",
                file_path=file_ref,
                line_start=1,
                line_end=len(lines) or 1,
                meta={"stats": stats}
            )
            if obs:
                observations.append(obs)

        # Fallback: ALWAYS emit at least one observation
        if not observations:
            reason = "EMPTY_OUTPUT" if not clean_stdout.strip() else "ADAPTER_REGEX_NO_MATCH"
            obs = create_observation(
                ObservationType.SQLMAP_RUNTIME_WARNING,
                subject="sqlmap_scan",
                key="fallback",
                value=f"No structured observations extracted (reason={reason})",
                file_path=file_ref,
                line_start=1,
                line_end=max(len(lines), 1),
                meta={"reason": reason, "stdout_length": len(clean_stdout)}
            )
            if obs:
                observations.append(obs)
            stats["warning"] += 1

        # Log adapter stats
        logger.info(f"SQLMAP_ADAPTER_STATS {stats}")

        return observations

    def supported_observation_types(self) -> Set[str]:
        return {
            "VULNERABLE_PARAMETER",
            "SQL_INJECTION_PAYLOAD",
            "DBMS_FINGERPRINT",
            "SQL_INJECTION_NEGATIVE",
            "SQLMAP_RESULT_POSITIVE",
            "SQLMAP_RESULT_NEGATIVE",
            "SQLMAP_INFO",
            "SQLMAP_RUNTIME_WARNING",
        }

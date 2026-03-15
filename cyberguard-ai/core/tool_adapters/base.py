from abc import ABC, abstractmethod
from typing import Dict, Any, List, Set, Optional

class ToolAdapter(ABC):
    """
    Abstract contract for security tool adapters.
    Ensures standardized preparation, execution, and parsing.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """The identifier for this adapter."""
        pass

    @abstractmethod
    def prepare(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Prepare tool configuration based on context.
        Returns dict with: command, args, env, metadata.
        """
        pass

    @abstractmethod
    def execute(self, runtime, prepared: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute the tool via the provided runtime.
        Returns dict with: raw_path, stdout, stderr, returncode.
        """
        pass

    @abstractmethod
    def parse(self, pack_dir: str, raw_path: str, stdout: str) -> List[Dict[str, Any]]:
        """
        Parse raw output into observations.
        observations must include 'raw_ref' with line details.
        """
        pass

    @abstractmethod
    def supported_observation_types(self) -> Set[str]:
        """Set of observation types this adapter can emit."""
        pass

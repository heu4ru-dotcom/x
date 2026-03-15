"""
Agents package initialization for CyberGuard-AI
Provides factory methods for specialized agents.
"""

from .planner import create_planner, PlannerAgent
from .scanner import create_scanner, ScannerAgent
from .critic import create_critic, CriticAgent
from .refiner import create_refiner, RefinerAgent
from .solver import create_solver, SolverAgent

# Phase 2: Advanced Reasoning imports
try:
    from .critic_v3_enhancements import CriticAgentV3, ContradictionDetector, enhance_critic_with_v3, create_critic as create_critic_v3
    # Override standard create_critic with v3 version
    create_critic = create_critic_v3
except ImportError:
    CriticAgentV3 = None
    ContradictionDetector = None
    enhance_critic_with_v3 = None

__all__ = [
    'create_planner',
    'PlannerAgent',
    'create_scanner',
    'ScannerAgent',
    'create_critic',
    'CriticAgent',
    'create_refiner',
    'RefinerAgent',
    'create_solver',
    'SolverAgent',
    'CriticAgentV3',
    'ContradictionDetector',
    'enhance_critic_with_v3',
]

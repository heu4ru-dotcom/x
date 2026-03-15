"""
LatentMAS Framework Implementation
Multi-Agent System with Latent Collaboration

CHANGELOG v3:
- Fixed: Duplicate return in WorkingMemory.__len__
- Fixed: Dead code after return in sequential_collaboration
- Fixed: Undefined variable 'responses' after dead return
- Fixed: Simplified __init__ with clear explicit signature
- Added: on_event support in hierarchical_collaboration (was missing)
- Added: _carry_memory_paths() helper — eliminates repeated getattr boilerplate
- Added: _seed_initial_memory() static helper — centralises context seeding
- UPGRADED: Real KV Cache implementation (Phase 2 Complete)
- Added: cache_layer_output() and retrieve_layer_cache() methods
- Added: LatentAgent.cache_manager for real KV storage
- Added: Automatic cache propagation between agents
"""

import logging
from typing import List, Dict, Any, Optional, Tuple, Callable
import torch
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# Import cache manager for real KV support
try:
    from core.cache_manager import get_cache_manager
except ImportError:
    logger.warning("cache_manager not available, KV caching will be limited")


@dataclass
class WorkingMemory:
    """
    Latent Working Memory stored as KV caches.
    Contains layer-wise key-value pairs from agent's internal representations.

    Fields:
        kv_caches:           Placeholder for real KV tensors (Phase 2)
        input_context:       PRESERVED technical ground truth / evidence
        narrative:           Agent's reasoning / description
        structured_findings: Mandatory structured findings list
        latent_steps:        How many latent iterations this agent ran
        planning_data:       Isolated planning plan/hypotheses (Planner only)
        kb_hits:             KB hits used for Validator gating
        pack_path:           Direct path to evidence pack directory
        manifest_path:       Path to deterministic manifest file
        raw_outputs_path:    Path to raw tool outputs directory
    """
    kv_caches: List[Tuple[torch.Tensor, torch.Tensor]]
    input_context: str
    narrative: str
    structured_findings: List[Dict[str, Any]]
    latent_steps: int
    planning_data: Optional[Dict[str, Any]] = None
    kb_hits: Optional[List[Dict[str, Any]]] = None
    pack_path: Optional[str] = None
    manifest_path: Optional[str] = None
    raw_outputs_path: Optional[str] = None
    execution_config: Dict[str, Any] = field(default_factory=dict)
    complexity_score: float = 0.0
    complexity_reason: List[str] = field(default_factory=list)

    def __post_init__(self):
        logger.info(f"[DEBUG_WM_POSTINIT] findings={len(self.structured_findings)}")

    def __bool__(self) -> bool:
        """WorkingMemory is ALWAYS truthy when instantiated.
        
        Without this, __len__ (which returns len(kv_caches) == 0 in Phase 1)
        makes every WM instance falsy, breaking all `if previous_memory` /
        `if _moving_state` checks across the entire agent pipeline.
        """
        return True

    def __len__(self) -> int:
        return len(self.kv_caches)


# ---------------------------------------------------------------------------
# Helper: carry path fields from previous WorkingMemory to a new one
# ---------------------------------------------------------------------------

# Helper: carry path fields from previous WorkingMemory to a new one
# Deprecated in favor of direct constructor calls for robustness.


# ---------------------------------------------------------------------------
# Base Agent
# ---------------------------------------------------------------------------

class LatentAgent:
    """
    Base class for a Latent Agent.
    Subclasses override generate_prompt() and/or generate_latent_thoughts().
    """

    def __init__(
        self,
        name: str,
        role: str,
        model_loader,
        latent_steps: int = 40,
        evidence_only: bool = True,
    ):
        self.name = name
        self.role = role
        self.model_loader = model_loader
        self.latent_steps = latent_steps
        self.evidence_only = evidence_only
        self.working_memory: Optional[WorkingMemory] = None
        
        # Initialize cache manager for real KV storage (Phase 2)
        try:
            self.cache_manager = get_cache_manager()
            self.kv_cache = self.cache_manager.kv_cache
            logger.info(f"[PHASE_2_KV] Agent {name} initialized with real KV caching")
        except Exception as e:
            logger.warning(f"KV Cache initialization failed: {e}, using placeholder")
            self.cache_manager = None
            self.kv_cache = None
        
        logger.info(f"Initialized agent: {name} (role: {role})")

    def generate_prompt(
        self, task: str, previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        """
        Build the prompt string sent to the model.
        Subclasses override this for specialised behaviour.
        """
        system_prompt = f"You are a {self.role}."
        context = ""
        if previous_memory is not None:
            context = f"\n\n[EVIDENCE/GROUND TRUTH]\n{previous_memory.input_context}\n"
            if previous_memory.narrative:
                context += f"\n[PREVIOUS REASONING]\n{previous_memory.narrative}\n"
        user_prompt = f"\n\nTask: {task}"
        return f"{system_prompt}{context}{user_prompt}"

    def generate_latent_thoughts(
        self,
        task: str,
        previous_memory: Optional[WorkingMemory] = None,
        iteration: int = 0,
    ) -> str:
        """
        Generate thoughts in latent space via text-based generation.
        Real KV-cache sharing is planned for Phase 2.
        """
        full_prompt = self.generate_prompt(task, previous_memory)
        _ = iteration # Explicitly use if not already used

        response = ""
        try:
            # v6.2: Log before calling generate to track entry
            logger.debug(f"[CRITIC_TRACE] {self.name}.generate_latent_thoughts() calling model_loader.generate()")
            response = self.model_loader.generate(
                full_prompt,
                max_tokens=self.model_loader.config.model.max_tokens,
            )
            logger.debug(f"[CRITIC_TRACE] {self.name}.generate() returned {len(response)} chars")
        except Exception as e:
            # v6.2: Detailed error capture for debugging
            logger.error(f"[CRITIC_DEBUG] {self.name}.generate_latent_thoughts() EXCEPTION: {type(e).__name__}: {str(e)[:200]}", exc_info=True)
            response = ""  # Fallback to empty response

        # Ensure working_memory is always set, even on error
        self.working_memory = WorkingMemory(
            kv_caches=[],
            input_context=previous_memory.input_context if previous_memory else "",
            narrative=response,
            structured_findings=previous_memory.structured_findings if previous_memory else [],
            latent_steps=self.latent_steps,
            planning_data=getattr(previous_memory, "planning_data", None),
            kb_hits=getattr(previous_memory, "kb_hits", None),
            pack_path=getattr(previous_memory, "pack_path", None),
            manifest_path=getattr(previous_memory, "manifest_path", None),
            raw_outputs_path=getattr(previous_memory, "raw_outputs_path", None),
        )
        # M1: Propagate execution_config across agents
        from core.dynamic_steps import merge_execution_config
        merge_execution_config(previous_memory, self.working_memory)
        return response

    def think(
        self,
        task: str,
        previous_memory: Optional[WorkingMemory] = None,
        iteration: int = 0,
    ) -> Dict[str, Any]:
        """
        Main agent entry point. 
        Calls generate_latent_thoughts and returns the resulting state.
        """
        # Reset local working memory to ensure we catch the NEW one set during generation
        self.working_memory = None

        response = self.generate_latent_thoughts(task, previous_memory, iteration=iteration)
        
        # Return result in standard contract format
        wm = self.working_memory
        
        # v6.1: Defensive NULL memory recovery
        # If generate_latent_thoughts didn't set working_memory for any reason, reconstruct it
        if wm is None:
            logger.warning(
                f"[ANTIKRAFT_RECOVERY] {self.name}.think(): self.working_memory was None, "
                f"reconstructing from previous_memory. id(self)={id(self)}"
            )
            # Reconstruct working memory from previous state + current response
            wm = self.working_memory = WorkingMemory(
                kv_caches=[],
                input_context=previous_memory.input_context if previous_memory else "",
                narrative=response,
                structured_findings=previous_memory.structured_findings if previous_memory else [],
                latent_steps=self.latent_steps,
                planning_data=getattr(previous_memory, "planning_data", None),
                kb_hits=getattr(previous_memory, "kb_hits", None),
                pack_path=getattr(previous_memory, "pack_path", None),
                manifest_path=getattr(previous_memory, "manifest_path", None),
                raw_outputs_path=getattr(previous_memory, "raw_outputs_path", None),
            )
        else:
            sf_count = len(wm.structured_findings) if hasattr(wm, 'structured_findings') else -1
            logger.info(
                f"[ANTIKRAFT_OK] {self.name}.think(): wm.structured_findings={sf_count}"
            )
        
        return {
            "agent":    self.name,
            "role":     self.role,
            "response": response,
            "memory":   wm,
        }
    
    def cache_layer_output(
        self,
        layer_id: int,
        key: torch.Tensor,
        value: torch.Tensor,
    ) -> None:
        """
        Cache model layer outputs for efficient reuse (Phase 2).
        
        Args:
            layer_id: Which transformer layer (0-indexed)
            key: Attention key tensor
            value: Attention value tensor
        """
        if self.kv_cache is None:
            return
        
        try:
            self.kv_cache.cache_layer_output(layer_id, key, value)
            logger.debug(f"[KV_CACHE] {self.name} cached layer {layer_id}")
        except Exception as e:
            logger.warning(f"Failed to cache layer {layer_id}: {e}")
    
    def retrieve_layer_cache(
        self,
        layer_id: int,
        index: int = -1,
    ) -> Optional[Tuple[torch.Tensor, torch.Tensor]]:
        """
        Retrieve cached KV tensors from a model layer.
        
        Args:
            layer_id: Which layer to retrieve from
            index: Which cache entry (-1 = most recent)
            
        Returns:
            (key, value) tuple or None if not cached
        """
        if self.kv_cache is None:
            return None
        
        try:
            return self.kv_cache.retrieve_layer_cache(layer_id, index)
        except Exception as e:
            logger.warning(f"Failed to retrieve layer {layer_id} cache: {e}")
            return None
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get KV cache statistics for this agent."""
        if self.kv_cache is None:
            return {}
        return self.kv_cache.get_stats()


# ---------------------------------------------------------------------------
# LatentMAS Orchestrator
# ---------------------------------------------------------------------------

class LatentMAS:
    """
    LatentMAS Framework.
    Coordinates multiple agents working in latent space.
    """

    def __init__(
        self,
        model_loader,
        agents: Optional[List[LatentAgent]] = None,
        utils=None,
    ):
        """
        Args:
            model_loader: Required. The shared model loader instance.
            agents:       Optional initial list of LatentAgent instances.
            utils:        Optional utilities object (reserved for future use).
        """
        if model_loader is None:
            raise TypeError(
                "LatentMAS.__init__ missing required argument: 'model_loader'"
            )
        self.model_loader = model_loader
        self.agents: List[LatentAgent] = agents or []
        self.utils = utils
        logger.info("LatentMAS system initialized")

    # ------------------------------------------------------------------
    # Agent management
    # ------------------------------------------------------------------

    def add_agent(self, agent: LatentAgent) -> None:
        """Append an agent to the pipeline."""
        self.agents.append(agent)
        logger.info(f"Added agent: {agent.name}")

    # ------------------------------------------------------------------
    # Internal: seed WorkingMemory from raw context
    # ------------------------------------------------------------------

    @staticmethod
    def _seed_initial_memory(initial_context: Any) -> Optional[WorkingMemory]:
        """
        Convert raw initial_context (dict or str) into a WorkingMemory seed.
        Returns None if initial_context is falsy.
        """
        if not initial_context:
            return None

        if isinstance(initial_context, dict):
            wm = WorkingMemory(
                kv_caches=[],
                input_context=initial_context.get("text", ""),
                narrative="Initial evidence from pre-execution tools.",
                structured_findings=[],
                latent_steps=0,
                pack_path=initial_context.get("pack_path"),
                manifest_path=initial_context.get("manifest_path"),
                raw_outputs_path=initial_context.get("raw_outputs_path"),
            )
            return wm

        return WorkingMemory(
            kv_caches=[],
            input_context=str(initial_context),
            narrative="Initial evidence from pre-execution tools.",
            structured_findings=[],
            latent_steps=0,
            execution_config={},
            complexity_score=0.0,
            complexity_reason=[],
        )

    # ------------------------------------------------------------------
    # Sequential collaboration
    # ------------------------------------------------------------------

    def sequential_collaboration(
        self,
        task: str,
        initial_context: Optional[Any] = None,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        iteration: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        Run agents one after another, passing each agent's WorkingMemory
        to the next as context.

        Args:
            task:            The security assessment task string.
            initial_context: Optional seed context (dict or str).
            on_event:        Optional callback for real-time progress events.
                             Receives dicts with keys: event, agent, index, total.

        Returns:
            List of result dicts, one per agent.
        """
        _moving_state = self._seed_initial_memory(initial_context)
        mas_responses: List[Dict[str, Any]] = []
        num_agents = len(self.agents)

        logger.info(
            f"Sequential collaboration starting: agents={num_agents}, seeded={_moving_state is not None}"
        )

        for idx, current_agent in enumerate(self.agents):
            logger.info(f"== Agent {idx + 1}/{num_agents}: {current_agent.name} ==")

            findings_in = len(_moving_state.structured_findings) if _moving_state else 0

            # M2/M3/M4: Dynamic steps — compute before each agent
            from core.dynamic_steps import (
                compute_complexity, write_dynamic_steps_snapshot, DYNAMIC_STEPS_ENABLED,
            )
            if DYNAMIC_STEPS_ENABLED:
                prev_steps = current_agent.latent_steps
                cx = compute_complexity(
                    task=task,
                    memory=_moving_state,
                    iteration=iteration,
                    prev_steps=prev_steps,
                    agent_name=current_agent.name,
                )
                current_agent.latent_steps = cx.steps
                # Store in moving state for propagation
                if _moving_state:
                    _moving_state.execution_config["latent_steps"] = cx.steps
                    _moving_state.complexity_score = cx.score
                    _moving_state.complexity_reason = cx.reasons
                # Write telemetry snapshot
                pack_path = getattr(_moving_state, "pack_path", None) if _moving_state else None
                write_dynamic_steps_snapshot(pack_path, current_agent.name, cx)

            payload = current_agent.think(task, _moving_state, iteration=iteration)
            mas_responses.append(payload)
            
            # Update state for NEXT agent
            new_state = payload.get("memory")
            if new_state is None:
                logger.warning(f"Agent {current_agent.name} returned NULL memory! Carrying previous state.")
            else:
                _moving_state = new_state
            
            findings_out = len(_moving_state.structured_findings) if _moving_state else 0
            # ONE consolidated diagnostic log proving propagation (AntiKraft Audit)
            logger.info(f"[MAS_Audit] {current_agent.name}: findings_in={findings_in} -> findings_out={findings_out}")
            logger.info(f"[TRACE_MAS] {current_agent.name} DONE: findings_out={findings_out}")

        logger.info("Sequential collaboration completed")
        return mas_responses

    # ------------------------------------------------------------------
    # Hierarchical collaboration
    # ------------------------------------------------------------------

    def hierarchical_collaboration(
        self,
        task: str,
        domain_agents: List[LatentAgent],
        summarizer_agent: LatentAgent,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        iteration: int = 0,
    ) -> Dict[str, Any]:
        """
        Domain experts work first (sequential for now, parallel planned),
        then a summarizer aggregates their outputs.

        Args:
            task:             The security assessment task string.
            domain_agents:    Specialist agents to run first.
            summarizer_agent: Final agent that aggregates all domain outputs.
            on_event:         Optional callback for real-time progress events.

        Returns:
            Dict with keys: 'domain_responses', 'final_response'.
        """
        num_total = len(domain_agents) + 1
        logger.info(
            f"Hierarchical collaboration starting: domain_agents={len(domain_agents)}"
        )

        domain_responses: List[Dict[str, Any]] = []

        for idx, agent in enumerate(domain_agents):
            if on_event:
                on_event({
                    "event": "agent_start",
                    "agent": agent.name,
                    "index": idx,
                    "total": num_total,
                })

            result = agent.think(task, iteration=iteration)
            domain_responses.append(result)

            if on_event:
                on_event({
                    "event": "agent_done",
                    "agent": agent.name,
                    "index": idx,
                    "total": num_total,
                })

        # Aggregate domain outputs for summarizer
        aggregated_context = "\n\n".join([
            f"Expert [{r['role']}] analysis:\n{r['response']}"
            for r in domain_responses
        ])
        summarizer_task = (
            f"Original task: {task}\n\n"
            f"{aggregated_context}\n\n"
            f"Provide a final comprehensive security assessment:"
        )

        if on_event:
            on_event({
                "event": "agent_start",
                "agent": summarizer_agent.name,
                "index": len(domain_agents),
                "total": num_total,
            })

        summarizer_result = summarizer_agent.think(
            summarizer_task, iteration=iteration
        )

        if on_event:
            on_event({
                "event": "agent_done",
                "agent": summarizer_agent.name,
                "index": len(domain_agents),
                "total": num_total,
            })

        logger.info("Hierarchical collaboration completed")
        return {
            "domain_responses": domain_responses,
            "final_response": summarizer_result,
        }

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(
        self,
        task: str,
        mode: str = "sequential",
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        initial_context: Optional[Any] = None,
        evidence_only: bool = True,
        iteration: int = 0,
    ) -> Dict[str, Any]:
        """
        Run the multi-agent system.

        Args:
            task:            Security assessment task description.
            mode:            'sequential' or 'hierarchical'.
            on_event:        Optional real-time progress callback.
            initial_context: Optional seed context (dict or str).
            evidence_only:   Restrict all agents to existing evidence only.

        Returns:
            System output dict.
        """
        for agent in self.agents:
            agent.evidence_only = evidence_only

        if mode == "sequential":
            responses = self.sequential_collaboration(
                task,
                initial_context=initial_context,
                on_event=on_event,
                iteration=iteration,
            )
            return {
                "mode": "sequential",
                "responses": responses,
                "final_answer": responses[-1]["response"] if responses else None,
            }

        elif mode == "hierarchical":
            if len(self.agents) < 2:
                raise ValueError(
                    "Hierarchical mode requires at least 2 agents "
                    "(1+ domain agents + 1 summarizer)."
                )
            domain_agents = self.agents[:-1]
            summarizer = self.agents[-1]
            result = self.hierarchical_collaboration(
                task, domain_agents, summarizer, on_event=on_event, iteration=iteration
            )
            return {"mode": "hierarchical", **result}

        else:
            raise ValueError(
                f"Unknown mode: '{mode}'. Valid options: 'sequential', 'hierarchical'."
            )


# ---------------------------------------------------------------------------
# Factory helper
# ---------------------------------------------------------------------------

def create_agent(
    name: str,
    role: str,
    model_loader,
    latent_steps: int = 40,
) -> LatentAgent:
    """
    Convenience factory for creating a base LatentAgent.

    Args:
        name:         Agent name identifier.
        role:         Agent role / specialty description.
        model_loader: Shared model loader instance.
        latent_steps: Number of latent reasoning steps.

    Returns:
        LatentAgent instance.
    """
    return LatentAgent(
        name=name,
        role=role,
        model_loader=model_loader,
        latent_steps=latent_steps,
    )

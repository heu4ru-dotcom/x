"""
Deep Scan Script for kf.iq
Uses the full chain of 5 agents with iterative scanning enabled.
"""

import os
import sys
import logging
import asyncio

# Add root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../')))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS
from agents import create_planner, create_scanner, create_critic, create_refiner, create_solver
from storage import get_db

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def run_deep_scan(target: str):
    print(f"[*] Starting Deep Scan Protocol for: {target}")
    
    # 1. Init Model
    loader = ModelLoader()
    if not loader.load("qwen2.5:7b", backend="ollama"):
        print("[!] Failed to load model.")
        return

    # 2. Init Multi-Agent System
    planner = create_planner(loader)
    scanner = create_scanner(loader)
    critic = create_critic(loader)
    refiner = create_refiner(loader)
    solver = create_solver(loader)
    
    mas = LatentMAS(loader, agents=[planner, scanner, critic, refiner, solver])

    # 3. Run Task
    task = f"Perform a DEEP security assessment of {target}. Follow OSSTMM/OWASP. Chains tools (Nmap, Nikto, Searchsploit) for comprehensive coverage."
    
    print("[...] Agents are collaborating in latent space...")
    results = mas.run(task, mode="sequential")
    
    # 4. Save and Print
    final_report = results['final_answer']
    report_path = f"reports/deep_scan_{target.replace('.', '_')}.md"
    os.makedirs("reports", exist_ok=True)
    
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(final_report)
        
    print(f"\n[+] Scan Completed. Report saved to: {report_path}")
    print("\n--- FINAL REPORT PREVIEW ---\n")
    print(final_report[:2000] + "...")

if __name__ == "__main__":
    asyncio.run(run_deep_scan("kf.iq"))

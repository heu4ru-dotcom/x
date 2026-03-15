"""
CLI Interface for CyberGuard-AI
Powered by Click.
"""

import click
import sys
import os
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

# Add root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../')))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS
from agents import create_planner, create_scanner, create_critic, create_refiner, create_solver
from storage import get_db
from ui.reporting.generator import get_report_generator

console = Console()

@click.group()
def cli():
    """CyberGuard-AI: AI-Powered Penetration Testing Platform."""
    pass

@cli.command()
@click.option('--target', required=True, help='Target IP or Domain (e.g., scanme.nmap.org)')
@click.option('--model', default='qwen2.5:7b', help='Ollama model to use')
def scan(target, model):
    """Perform a security scan on a target."""
    console.print(Panel(f"[bold cyan]CyberGuard-AI[/bold cyan]\nStarting scan on: [green]{target}[/green]\nUsing model: [yellow]{model}[/yellow]"))
    
    try:
        # 1. Init Database
        db = get_db()
        session_id = db.create_session(target)
        
        # 2. Init Model
        with console.status("[bold blue]Loading model and initializing agents...", spinner="aesthetic"):
            loader = ModelLoader()
            if not loader.load(model, backend="ollama"):
                console.print("[red]Error: Could not load model. Is Ollama running?[/red]")
                return

            # 3. Create Multi-Agent System
            planner = create_planner(loader)
            scanner = create_scanner(loader)
            critic = create_critic(loader)
            refiner = create_refiner(loader)
            solver = create_solver(loader)
            mas = LatentMAS(loader, agents=[planner, scanner, critic, refiner, solver])

        # 4. Run Sequential Collaboration
        task = f"Perform a security assessment of {target}. Identify open ports and vulnerabilities."
        
        console.print(f"[cyan]Executing 5-agent security chain for {target}...[/cyan]")
        results = mas.run(task, mode="sequential")
            
        # 5. Store Results & Generate Report
        db.save_report(session_id, "reports/", results['final_answer'])
        
        # 6. Final Outputs
        generator = get_report_generator()
        session_data = db.get_session_results(session_id)
        md_path = generator.generate_markdown(session_data)
        pdf_path = generator.generate_pdf(session_data)
        
        console.print(f"\n[bold green]Scan Completed Successfully![/bold green]")
        console.print(f"Session ID: [cyan]{session_id}[/cyan]")
        console.print(f"Reports saved to: [blue]reports/[/blue]")
        
    except Exception as e:
        console.print(f"\n[bold red]Error during scan:[/bold red] {e}")

@cli.command()
def history():
    """Show previous scan sessions."""
    db = get_db()
    import sqlite3
    with sqlite3.connect(db.db_path) as conn:
        conn.row_factory = sqlite3.Row
        sessions = conn.execute('SELECT * FROM sessions ORDER BY id DESC').fetchall()
        
    if not sessions:
        console.print("[yellow]No scan history found.[/yellow]")
        return
        
    from rich.table import Table
    table = Table(title="Scan History")
    table.add_column("ID", style="cyan")
    table.add_column("Target", style="green")
    table.add_column("Started", style="blue")
    table.add_column("Status", style="magenta")
    
    for s in sessions:
        table.add_row(str(s['id']), s['target'], s['start_time'], s['status'])
        
    console.print(table)

@cli.command()
@click.argument('session_id', type=int)
def show_report(session_id):
    """Show details of a specific scan session."""
    db = get_db()
    data = db.get_session_results(session_id)
    if not data['session']:
        console.print(f"[red]Session {session_id} not found.[/red]")
        return
        
    console.print(Panel(f"Target: [green]{data['session']['target']}[/green]\nStatus: [yellow]{data['session']['status']}[/yellow]", title=f"Session {session_id} Details"))
    if data['report']:
        console.print(Markdown(data['report']['content_md']))
    else:
        console.print("[yellow]Report not yet generated for this session.[/yellow]")

@cli.command()
def list_models():
    """List available local models."""
    import ollama
    try:
        models = ollama.list()
        console.print("[bold cyan]Available Models:[/bold cyan]")
        for m in models['models']:
            console.print(f"- {m['name']} ({m['size'] / 1e9:.2f} GB)")
    except Exception as e:
        console.print(f"[red]Error connecting to Ollama: {e}[/red]")

if __name__ == "__main__":
    cli()

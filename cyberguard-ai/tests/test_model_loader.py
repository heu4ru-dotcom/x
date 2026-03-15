"""
Test Model Loader
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.model_loader import ModelLoader
from core.config import Config, get_config
from rich.console import Console

console = Console()


def test_device_detection():
    """Test GPU/CPU detection"""
    console.print("\n[bold]Test 1: Device Detection[/bold]")
    loader = ModelLoader()
    console.print(f"Device: {loader.device}")
    assert loader.device in ["cuda", "cpu"]
    console.print("[green]+ Pass[/green]")


def test_list_ollama_models():
    """Test listing Ollama models"""
    console.print("\n[bold]Test 2: List Ollama Models[/bold]")
    loader = ModelLoader()
    models = loader.list_ollama_models()
    console.print(f"Available models: {models}")
    console.print("[green]+ Pass[/green]")


def test_load_model():
    """Test loading a model"""
    console.print("\n[bold]Test 3: Load Model[/bold]")
    
    config = get_config()
    loader = ModelLoader(config)
    
    # Try to load the default model
    success = loader.load(backend="ollama")
    
    if success:
        console.print("[green]+ Model loaded successfully[/green]")
    else:
        console.print("[red]- Failed to load model[/red]")
    
    assert success, "Model loading failed"
    console.print("[green]+ Pass[/green]")


def test_generate():
    """Test text generation"""
    console.print("\n[bold]Test 4: Generate Text[/bold]")
    
    loader = ModelLoader()
    loader.load(backend="ollama")
    
    prompt = "What is penetration testing?"
    console.print(f"[cyan]Prompt:[/cyan] {prompt}")
    
    response = loader.generate(prompt, max_tokens=100)
    console.print(f"[cyan]Response:[/cyan] {response[:200]}...")
    
    assert len(response) > 0, "Generation failed"
    console.print("[green]+ Pass[/green]")


def main():
    """Run all tests"""
    console.print("="*50)
    console.print("  CyberGuard-AI Model Loader Tests")
    console.print("="*50)
    
    try:
        test_device_detection()
        test_list_ollama_models()
        test_load_model()
        test_generate()
        
        console.print("\n" + "="*50)
        console.print("  All Tests Passed!")
        console.print("="*50 + "\n")
        
    except Exception as e:
        console.print(f"\n[bold red]Test Failed:[/bold red] {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()


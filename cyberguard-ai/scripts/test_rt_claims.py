"""Quick RT1/RT2 claim check."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.scanner import ScannerAgent
from core.model_loader import ModelLoader

PACK = "evidence_packs/evidence_pack_20260224_205926"
ml = ModelLoader()
scanner = ScannerAgent(ml)

for it_num in (1, 2, 3):
    mpath = os.path.join(PACK, "raw_outputs", f"manifest_it{it_num}.json")
    if not os.path.exists(mpath):
        continue
    ev = scanner.load_evidence_text(PACK, mpath)
    r = scanner.analyze_findings(ev, PACK, mpath)
    claims = r["claims"]
    print(f"\n=== RT{it_num} Claims ({len(claims)} total) ===")
    for c in claims:
        sev = c.get("severity", "?")
        title = c.get("title", "?")
        snip = c.get("evidence_snippet", "")[:60]
        print(f"  [{sev}] {title}")
        print(f"       snippet: {snip}")

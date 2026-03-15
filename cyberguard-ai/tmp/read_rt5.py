import json, sys

pack = r"g:\shanon ai agent\cyberguard-ai\evidence_packs\evidence_pack_20260225_150112"
vp = f"{pack}\\validator_output.json"

with open(vp, 'r', encoding='utf-8') as f:
    d = json.load(f)

s = d["validation_summary"]
v = d["violations"]

print("=== VALIDATION SUMMARY ===")
for k, val in s.items():
    print(f"  {k}: {val}")

print(f"\n=== HALLUCINATION VIOLATIONS ({len(v['hallucinations'])}) ===")
for h in v["hallucinations"][:20]:
    token = h.get("token", h.get("service", "?"))
    reason = h.get("reason", "")[:100]
    print(f"  - [{token}] {reason}")

print(f"\n=== EVIDENCE MISMATCHES ({len(v['evidence_mismatches'])}) ===")
for m in v["evidence_mismatches"][:10]:
    print(f"  - {m.get('id','?')}: {m.get('reason','')[:80]}")

print(f"\n=== MOJIBAKE ({len(v['mojibake'])}) ===")
for m in v["mojibake"][:5]:
    print(f"  - {m}")

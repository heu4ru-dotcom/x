"""
Demo script for PostFilter using sample findings.
"""

from core.post_filter import PostFilter

sample_findings = [
    {
        "title": "Overly Permissive CORS: Access-Control-Allow-Origin: *",
        "evidence_snippet": "Access-Control-Allow-Origin: *",
        "severity": "medium",
        "confidence": 0.6,
        "evidence_source_type": "tool_generated",
    },
    {
        "title": "Possible false positive: suspicious string in comments",
        "evidence_snippet": "// TODO: remove this in production",
        "severity": "low",
        "confidence": 0.2,
        "evidence_source_type": "manual",
    },
]

pf = PostFilter()
# add an example false-positive (optional)
pf.add_false_positive_examples(["// TODO: remove this in production", "debug: stacktrace output"])

out = pf.filter_findings(sample_findings)
for f in out:
    print(f"Title: {f['title']}")
    print(f"  Likely FP: {f['post_filter']['likely_false_positive']}")
    print(f"  FP Score: {f['post_filter']['fp_score']:.2f}")
    print(f"  Final Score: {f['post_filter']['final_score']:.2f}\n")

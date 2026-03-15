"""
reports package
توفر وظائف لإنشاء تقارير حملات فريق الاختراق، وتصدير حزم الأدلة.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def generate_report(campaign, details=""):
    """إنشاء تقرير نصي بسيط للمهمة المعطاة"""
    filename = f"redteam_report_{campaign.name}.md"
    path = os.path.join(BASE_DIR, filename)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(f"# Campaign Report: {campaign.name}\n")
        f.write(f"Status: {campaign.status}\n\n")
        f.write(f"Details:\n{details}\n")
    return path


def package_evidence(campaign, evidence_list):
    """حزم الأدلة المرتبطة بحملة"""
    packname = f"evidence_{campaign.name}.json"
    path = os.path.join(BASE_DIR, packname)
    with open(path, 'w', encoding='utf-8') as f:
        import json
        json.dump({'campaign': campaign.name, 'evidence': evidence_list}, f, indent=2)
    return path

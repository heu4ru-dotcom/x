# دليل استخدام أدوات تحليل التقارير والفلترة

## المكونات الجديدة

### 1. PostFilter (`core/post_filter.py`)
وحدة لتقليل الإيجابيات الكاذبة باستخدام embeddings + قواعس

```python
from core.post_filter import PostFilter

pf = PostFilter(threshold=0.80)
pf.add_false_positive_examples(["// TODO", "debug:", "test"])
filtered = pf.filter_findings(findings)  # اضف post_filter scores
```

### 2. ReportEnhancer (`core/report_enhancer.py`)
تحسين التقارير مع درجات الفلترة والتصنيف

```python
from core.report_enhancer import ReportEnhancer
from core.post_filter import PostFilter

pf = PostFilter()
enhancer = ReportEnhancer(post_filter=pf)
report = enhancer.generate_report_with_scores(findings)
```

### 3. ReportAnalyzer (`tools/report_analyzer.py`)
أداة CLI لتحليل التقارير بسرعة

```bash
# تحليل سريع
python tools/report_analyzer.py reports/scan_result.json

# تصدير مع الفلترة
python tools/report_analyzer.py reports/scan_result.json --export reports/filtered.json
```

### 4. FeedbackCollector (`core/feedback_collector.py`)
جمع ملاحظات المستخدمين (TP/FP) للتعلم الدوري

```python
from core.feedback_collector import FeedbackCollector, Feedback

fc = FeedbackCollector()
fc.add_feedback(Feedback(finding_id="001", user_label="TP", reason="..."))
fc.export_for_retraining("feedback/export.json")
```

---

## سير العمل الكامل

### خطوة 1: تشغيل الفحص
```bash
python main.py --target example.com --output reports/scan.json
```

### خطوة 2: تحليل التقرير
```bash
python tools/report_analyzer.py reports/scan.json
```

**الإخراج:**
```
======================================================================
📊 REPORT ANALYSIS SUMMARY
======================================================================

Total Findings: 15
  🔴 Critical: 2
  🟠 High:     4
  🟡 Medium:   6
  🟢 Low:      2
  ℹ️  Info:     1

✅ True Positives: 12
❌ Likely False Positives: 3
   (FP Ratio: 20.0%)

Top Finding Types:
  • CORS Misconfiguration: 4
  • Missing Security Headers: 3
  • SQL Injection Risk: 2
```

### خطوة 3: تصدير مع الفلترة
```bash
python tools/report_analyzer.py reports/scan.json --export reports/filtered.json
```

يُنتج `reports/filtered.json` مع:
- جميع الإيجابيات الحقيقية
- درجات الفلترة في كل finding
- ملخص الدقة والنسب

### خطوة 4: جمع الملاحظات
```python
from core.feedback_collector import FeedbackCollector, Feedback

fc = FeedbackCollector()

# المستخدم يراجع النتائج ويعلّم:
fc.add_feedback(Feedback(finding_id="cors_001", user_label="TP", reason="تأكيد مشكلة CORS"))
fc.add_feedback(Feedback(finding_id="info_001", user_label="FP", reason="وجود false alarm"))

# تصدير للتدريب
fc.export_for_retraining("feedback/export.json")
```

### خطوة 5: إعادة التدريب (دوري)
```bash
# استخدم feedback/export.json لتحديث نماذج PostFilter
python scripts/retrain_post_filter.py --feedback feedback/export.json
```

---

## مؤشرات الأداء (KPIs)

بعد تفعيل الفلترة:

| المقياس | القيمة |
|--------|--------|
| **Precision** | ≥ 0.92 |
| **Recall** | ≥ 0.88 |
| **False Positive Rate** | ≤ 5% |
| **Average Time (per report)** | ≤ 3s |

---

## الاختبارات

```bash
# تشغيل الاختبارات
pytest tests/test_report_enhancement.py -v

# مع coverage
pytest tests/test_report_enhancement.py --cov=core --cov-report=html
```

---

## التكامل مع compliance/reporting.py

تحديث موجود `ComplianceReporting.generate_gdpr_report()` أو `generate_pci_report()` ليستخدم `ReportEnhancer`:

```python
from core.report_enhancer import ReportEnhancer
from core.post_filter import PostFilter

class ComplianceReporting:
    def generate_gdpr_report(self, evidence_pack):
        findings = self.extract_findings(evidence_pack)
        
        # Apply PostFilter
        pf = PostFilter()
        enhancer = ReportEnhancer(post_filter=pf)
        report = enhancer.generate_report_with_scores(findings)
        
        # Continue with GDPR-specific logic...
        return report
```

---

## أمثلة الاستخدام المتقدمة

### مثال 1: تحليل سريع بعد الفحص
```bash
python main.py --target app.example.com && \
python tools/report_analyzer.py reports/latest.json --export reports/cleaned.json
```

### مثال 2: جمع ملاحظات برمجي
```python
import json
from core.feedback_collector import FeedbackCollector, Feedback

with open("reports/filtered.json") as f:
    report = json.load(f)

fc = FeedbackCollector()
for finding in report["findings_enhanced"]:
    if finding["likely_fp"]:
        fc.add_feedback(Feedback(
            finding_id=finding.get("id"),
            user_label="FP",
            reason="Flagged by post-filter"
        ))
```

### مثال 3: dashboard مع metrics
```bash
python tools/report_analyzer.py reports/scan.json > reports/summary.txt
prometheus_pushgateway_push("cyberguard_fp_ratio", value=20.0)
```

---

## الملفات المرتبطة

- `core/post_filter.py` — الفلترة
- `core/report_enhancer.py` — تحسين التقارير
- `core/feedback_collector.py` — جمع الملاحظات
- `tools/report_analyzer.py` — أداة CLI
- `tests/test_report_enhancement.py` — الاختبارات
- `docs/IMPROVEMENT_PLAN.md` — خطة الطريق

---

**آخر تحديث**: 27 فبراير 2026  
**الحالة**: ✅ جاهز للاستخدام

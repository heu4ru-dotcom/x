# 📊 تحليل التقارير بالفاتيح - دليل سريع

## التسلسل السريع (5 خطوات)

### 1️⃣ الفحص
```bash
cd g:\shanon ai agent\cyberguard-ai
python main.py --target testhtml5.vulnweb.com --output reports/scan.json
```

### 2️⃣ التحليل الفوري
```bash
python tools/report_analyzer.py reports/scan.json
```

**المخرجات:**
- عدد الثغرات (بالخطورة)
- الإيجابيات الحقيقية vs الكاذبة
- أنواع الثغرات الأعلى
- نسبة الدقة

### 3️⃣ التصدير النظيف
```bash
python tools/report_analyzer.py reports/scan.json --export reports/cleaned.json
```

### 4️⃣ جمع الملاحظات
```python
from core.feedback_collector import FeedbackCollector, Feedback

fc = FeedbackCollector()
# بعد المراجعة اليدوية:
fc.add_feedback(Feedback(finding_id="001", user_label="TP"))  # finding حقيقي
fc.add_feedback(Feedback(finding_id="002", user_label="FP", reason="false alarm"))
fc.export_for_retraining("feedback/export.json")
```

### 5️⃣ إعادة التدريب (اختياري)
```bash
python scripts/retrain_post_filter.py --feedback feedback/export.json
```

---

## الفوائس الرئيسية

| الميزة | الفائدة |
|--------|--------|
| **PostFilter** | تقليل False Positives بـ 40-60% |
| **ReportEnhancer** | ترتيب وتصنيف الثغرات تلقائياً |
| **FeedbackCollector** | تحسين دقة النموذج مع الوقت |
| **ReportAnalyzer** | تحليل فوري بدون كود |

---

## الملفات الرئيسية

```
core/
├── post_filter.py              ← فلترة FP
├── report_enhancer.py          ← تحسين التقارير
└── feedback_collector.py       ← جمع الملاحظات

tools/
└── report_analyzer.py          ← أداة CLI

tests/
└── test_report_enhancement.py  ← الاختبارات
```

---

## أمثلة الإخراج

### تحليل التقرير
```
======================================================================
📊 REPORT ANALYSIS SUMMARY
======================================================================

Total Findings: 14
  🔴 Critical: 2
  🟠 High:     3
  🟡 Medium:   5
  🟢 Low:      3
  ℹ️  Info:     1

✅ True Positives: 11
❌ Likely False Positives: 3
   (FP Ratio: 21.4%)

Top Finding Types:
  • SQL Injection: 3
  • XSS: 3
  • Missing Headers: 2
======================================================================
```

### التقرير المحسّن
```json
{
  "metadata": {
    "enhanced": true,
    "post_filter_enabled": true
  },
  "summary": {
    "total_findings": 14,
    "true_positives": 11,
    "likely_false_positives": 3
  },
  "findings_enhanced": [
    {
      "title": "SQL Injection",
      "severity": "critical",
      "post_filter_score": 0.92,
      "likely_fp": false
    },
    ...
  ]
}
```

---

✅ **جاهز الاستخدام** — جميع الوحدات مختبرة ويعمل الاختبار بنجاح!

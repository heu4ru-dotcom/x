# خطة تحسين دقة الفحص والتقارير — ملخص تنفيذي

## أهداف
- تقليل False Positives بنسبة >= 60%
- رفع دقة التصنيف إلى ≥ 95%
- تحسين تقارير الاكتشاف لتتضمن CVSS، SARIF، وروابط دليل الأدلة (evidence links)
- إنشاء حلقة ملاحظات قابلة للتعلم (feedback loop)

## خطوات تنفيذية (مُوصى بها)

1. Post-processing (المرحلة 1)
   - تنفيذ `PostFilter` (ML + heuristics) لتحليل النتائج قبل التبليغ
   - اعتماد نموذج embeddings من `sentence-transformers` للتشابه مع أمثلة FP
   - قواعد احترازية (confidence thresholds، evidence_source checks)

2. Ground-truth & Feedback (المرحلة 2)
   - واجهة لتمييز النتائج يدوياً (TP/FP)
   - تخزين التعليقات في `feedback/` وربطها بسجل `AuditTrail`
   - دورية retraining للنماذج

3. تحسين التقارير (المرحلة 3)
   - إضافة CVSS scoring وCWEs لكل finding
   - دعم تصدير SARIF وPDF وJSON
   - ربط كل finding بقطعة من الأدلة (`raw_outputs` + sig hashes)

4. تحسين قواعد KB (المرحلة 4)
   - توسيع `kb_defensive_web_api_security.md` بقواعد false-positive filters
   - إنشاء test-cases لكل قاعدة جديدة

5. CI & Validation (المرحلة 5)
   - إضافة اختبارات end-to-end للفيلترات
   - اختبار تلقائي على مجموعة بيانات FP/TP

6. مراقبة الأداء (المرحلة 6)
   - مراقبة precision/recall عبر Prometheus metrics
   - تنبيهات عند انخفاض الدقة

## مؤشرات النجاح (KPIs)
- Precision ≥ 0.92
- Recall ≥ 0.88
- False Positive Rate ≤ 5%
- Average report generation time ≤ 3s

## مخرجات متوقعة
- `core/post_filter.py` (مبدئي)
- `tools/post_filter_demo.py` (demo)
- `reports/` مع خرائط SARIF وCVSS عند التفعيل
- `feedback/` لتخزين التعليقات

---

يمكنني البدء بتنفيذ المرحلة 1 الآن (PostFilter integration) ودمجها في مسار التقرير. أؤكد التنفيذ العملي (كتابة الكود، اختبار محلي، وتحديث `reporting` لتمرير النتائج عبر الفلتر). هل أبدأ الدمج الفعلي الآن؟
# 🚀 Web UI Phase 1 - Quick Start Guide (عربي/English)

## English Quick Start

### What's New?
CyberGuard-AI now includes a professional web dashboard with:
- **Real-time KPI metrics** (Critical/High/Medium findings, Accuracy)
- **Interactive charts** (Severity distribution, False positive ratio)
- **Report listing** with search and severity filtering
- **Report details** with findings viewer and export options
- **Auto-refresh** metrics every 30 seconds

### Installation
1. Existing installation required: `python ui/web/app.py`
2. No new dependencies (Chart.js via CDN)
3. Ensure `reports/` directory exists with scan JSON files

### Access Dashboard
```
Browser: http://localhost:8000/dashboard
API: http://localhost:8000/api/dashboard/summary
```

### Main Features
| Feature | Description | Usage |
|---------|-------------|-------|
| **KPI Cards** | Critical/High/Medium/Accuracy | Auto-load from reports |
| **Charts** | Bar + Doughnut visualizations | Real-time data |
| **Search** | Find reports by target domain | Type in search box |
| **Filter** | By severity level | Select from dropdown |
| **Report Modal** | View findings with details | Click any report card |
| **Export** | Download as JSON | Click "📥 تنزيل JSON" button |

### API Endpoints
```
GET /api/dashboard/summary     → KPI + recent reports + metrics
GET /api/dashboard/metrics     → Severity distribution + FP stats
GET /api/reports/list          → Paginated report listing
GET /api/reports/{id}          → Full report JSON
GET /api/reports/{id}/findings → Filtered findings (severity, search)
GET /api/reports/{id}/export   → Export as JSON or CSV
```

### Example Workflow
1. **Open Dashboard**: `http://localhost:8000/dashboard`
2. **View KPIs**: Cards auto-load with current metrics
3. **Check Charts**: Bar chart shows severity distribution
4. **Search Reports**: Type domain name in search box
5. **Filter by Severity**: Select "🔴 حرجة" (Critical)
6. **Click Report**: Modal shows all findings
7. **Export**: Click "📥 تنزيل JSON" to download

---

## Arabic Quick Start (دليل البدء السريع بالعربية)

### ما الجديد؟
لوحة قيادة احترافية مع:
- **مقاييس فورية** (حرجة/عالية/متوسطة، الدقة)
- **رسوم بيانية تفاعلية** (توزيع الخطورة، معدل الإيجابيات الكاذبة)
- **قائمة التقارير** مع البحث والتصفية
- **تفاصيل التقارير** مع عرض النتائج والتصدير
- **تحديث تلقائي** كل 30 ثانية

### البدء
```bash
cd cyberguard-ai
python ui/web/app.py
```

### الوصول للوحة القيادة
```
المتصفح: http://localhost:8000/dashboard
API: http://localhost:8000/api/dashboard/summary
```

### المميزات الرئيسية

#### 1️⃣ بطاقات المقاييس (KPI Cards)
- 🔴 النتائج الحرجة
- 🟠 النتائج العالية
- 🟡 النتائج المتوسطة
- ✅ نسبة الدقة

#### 2️⃣ الرسوم البيانية
- 📊 توزيع الخطورة (مخطط عمودي)
- 📈 معدل الإيجابيات الكاذبة (مخطط دائري)

#### 3️⃣ البحث والتصفية
```
البحث: اكتب اسم الهدف (مثال: example.com)
التصفية: اختر مستوى الخطورة
```

#### 4️⃣ عرض التقرير
```
انقر على بطاقة التقرير
→ يظهر نافذة مع تفاصيل النتائج
→ انقر "📥 تنزيل JSON" للتصدير
```

### نقاط النهاية (API Endpoints)

```bash
# الملخص
curl http://localhost:8000/api/dashboard/summary

# قائمة التقارير
curl http://localhost:8000/api/reports/list?limit=20

# تفاصيل التقرير
curl http://localhost:8000/api/reports/scan_example_20250220

# النتائج المفلترة
curl "http://localhost:8000/api/reports/scan_example_20250220/findings?severity=critical"

# التصدير
curl "http://localhost:8000/api/reports/scan_example_20250220/export?format=csv" > report.csv
```

### مثال على العمل
1. 🌐 **افتح اللوحة**: `http://localhost:8000/dashboard`
2. 📊 **اطّلع على المقاييس**: البطاقات الأربع تحمل تلقائياً
3. 📈 **تحقق من الرسوم البيانية**: المخطط العمودي يظهر التوزيع
4. 🔍 **ابحث عن التقرير**: اكتب اسم النطاق
5. 🎯 **صفّ حسب الخطورة**: اختر من القائمة المنسدلة
6. 📋 **افتح التقرير**: انقر على البطاقة
7. 💾 **صدّر**: انقر "📥 تنزيل JSON"

### هيكل البيانات المتوقع

التقارير يجب أن تكون في مجلد `reports/` بتنسيق JSON:

```json
{
  "target": "example.com",
  "created": "2025-02-20T10:30:00",
  "summary": {
    "total_findings": 15,
    "by_severity": {
      "critical": 2,
      "high": 4,
      "medium": 6,
      "low": 2,
      "info": 1
    },
    "likely_fps_count": 3
  },
  "findings_enhanced": [
    {
      "title": "SQL Injection",
      "severity": "critical",
      "description": "...",
      "tool": "sqlmap",
      "post_filter": {
        "likely_false_positive": false,
        "final_score": 0.85
      }
    }
  ]
}
```

### المجلدات المهمة

```
cyberguard-ai/
├── ui/web/
│   ├── app.py                          ← تطبيق FastAPI
│   ├── dashboard_routes.py             ← نقاط النهاية 🆕
│   └── templates/
│       └── dashboard_enhanced.html     ← القالب 🆕
├── static/
│   ├── js/
│   │   └── dashboard.js                ← منطق JavaScript 🆕
│   └── css/
│       └── dashboard.css               ← الأنماط 🆕
└── reports/                            ← ملفات التقارير
    ├── scan_example_com_20250220.json
    └── ...
```

### استكشاف الأخطاء

**المشكلة**: لا تظهر البطاقات
- ✅ تحقق من وجود `reports/` ومحتواه

**المشكلة**: الرسوم البيانية فارغة
- ✅ تحقق من صيغة JSON في التقارير
- ✅ تأكد من وجود `by_severity` في `summary`

**المشكلة**: لا تظهر التقارير
- ✅ تحقق من أسماء الملفات (يجب أن تبدأ بـ `scan_`)
- ✅ تأكد من أن JSON صحيح

### الأوامر المهمة

```bash
# بدء الخادم
python ui/web/app.py

# اختبار نقطة النهاية
curl http://localhost:8000/api/dashboard/summary | python -m json.tool

# فحص الملفات
ls -la reports/
ls -la static/js/dashboard.js
ls -la ui/web/dashboard_routes.py
```

### المساعدة

```
المشكلة → الحل
─────────────────────────────────────────
خطأ 404  → تحقق من مسار URL
خطأ 500  → افحص سجل الخادم (logs)
بطيء    → زيادة حد الموارد (RAM, CPU)
لا بيانات → تحقق من ملفات التقارير
```

---

**إصدار**: 1.0  
**التاريخ**: 2025-02-20  
**الحالة**: ✅ جاهز للاستخدام  
**المرحلة**: Web UI Phase 1 - Dashboard

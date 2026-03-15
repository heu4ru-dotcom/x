# نظام المراقبة والأيقونات - CyberGuard-AI

**التاريخ**: 3 مارس 2026  
**الحالة**: ✅ **جاهز**  

---

## 📋 نظرة عامة

تم إضافة نظام مراقبة شامل يوفر:
- ✅ مراقبة فورية لجميع مكونات النظام
- ✅ أيقونات وألوان توضيحية لكل حالة
- ✅ سجلات مفصلة لتتبع العمليات والأخطاء
- ✅ واجهة تفاعلية لعرض حالة كل مكون

---

## 🏗️ البنية المعمارية

### 1. **Core Module** - `core/health_check.py` (720 سطر)

**الفئة الرئيسية**: `SystemHealthCheck`

#### الفحوصات المُنفذة:

```
1. Ollama (🦙)
   ✓ الاتصال بـ API
   ✓ عدد النماذج المتاحة
   ✓ وقت الاستجابة
   
2. قاعدة البيانات (🗄️)
   ✓ الاتصال والاستعلام
   ✓ وقت الاستجابة
   
3. Telegram 2FA (📱)
   ✓ حالة التكوين
   ✓ حالة التطبيق
   
4. Gemini API (✨)
   ✓ وجود المفتاح  
   ✓ حالة التكوين
   
5. Redis (⚡)
   ✓ الاتصال والاتاحة
   ✓ وقت الاستجابة
```

#### الدوال الرئيسية:

```python
async check_ollama()        → فحص Ollama
async check_database()      → فحص قاعدة البيانات
async check_telegram_2fa()  → فحص 2FA
async check_gemini_api()    → فحص Gemini
async check_redis()         → فحص Redis
async run_all_checks()      → تشغيل جميع الفحوصات بـ asyncio
```

### 2. **Logging Module** - `core/logging_config.py` (120 سطر)

**الدالة الرئيسية**: `setup_logging()`

#### أنواع السجلات:

```
📄 logs/cyberguard_YYYYMMDD.log
   ├─ جميع العمليات (DEBUG+)
   ├─ تدوير يومي
   └─ حد أقصى 10 ملفات

📄 logs/health_checks.log
   ├─ نتائج فحوصات الصحة
   ├─ INFO+ level
   └─ تدوير كل 5MB

📄 logs/api_requests.log
   ├─ جميع طلبات الـ API
   ├─ وقت الاستجابة
   └─ رموز الحالة

📄 logs/errors.log
   ├─ الأخطاء فقط (ERROR+)
   ├─ تتبع العمليات الالة
   └─ معلومات التصحيح
```

### 3. **API Logging** - `ui/web/api_logging.py` (50 سطر)

**Middleware**: `APILoggingMiddleware`

يسجل:
- طريقة الطلب (GET, POST, etc)
- المسار
- رمز الحالة
- وقت الاستجابة
- عنوان IP أصلي
- الأخطاء

### 4. **UI Template** - `ui/web/templates/health_status.html` (380 سطر)

**الميزات**:
- ✓ عرض 5 مكونات
- ✓ بطاقات زجاجية (Glassmorphism)
- ✓ ألوان توضيحية
- ✓ أيقونات ديناميكية
- ✓ تحديث تلقائي كل 30 ثانية
- ✓ ملخص إحصائي

---

## 🔗 API Endpoints

### 1. **فحص شامل**
```
GET /api/health/status
```

**الاستجابة**:
```json
{
  "timestamp": "2026-03-03T14:30:00",
  "total_checks": 5,
  "components": {
    "ollama": {
      "status": "online",
      "endpoint": "http://localhost:11434",
      "models": 6,
      "response_time_ms": 125
    },
    "database": {
      "status": "online",
      "type": "SQLite",
      "response_time_ms": 10
    },
    "telegram_2fa": {
      "status": "idle",
      "configured": true,
      "app_running": false
    },
    "gemini_api": {
      "status": "online",
      "configured": true
    },
    "redis": {
      "status": "unavailable",
      "error": "Redis not running (optional)"
    }
  },
  "check_duration_ms": 850,
  "overall_status": "healthy"
}
```

### 2. **فحص سريع**
```
GET /api/health/quick
```

**الاستجابة** (مخزنة مؤقتاً):
```json
{
  "status": "ok",
  "timestamp": "2026-03-03T14:30:00"
}
```

### 3. **الواجهة**
```
GET /health
```
يفتح صفحة تفاعلية لعرض الحالة.

---

## 🎨 الحالات والألوان

| الحالة | اللون | الأيقونة | المعنى |
|--------|-------|---------|--------|
| online | 🟢 أخضر | ● | متصل وعامل بشكل طبيعي |
| offline | 🔴 أحمر | ● | غير متصل |
| timeout | 🟠 برتقالي | ● | انتهت فترة الانتظار |
| error | 🔴 أحمر | ● | حدث خطأ |
| idle | 🟡 أصفر | ● | معطل (اختياري) |
| unavailable | ⚫ رمادي | ● | غير متاح |

---

## 📊 قراءة السجلات

### 1. **السجل الرئيسي**
```bash
tail -f logs/cyberguard_20260303.log

# النتيجة:
2026-03-03 14:30:00 - CyberGuard - INFO - run_scan - Start scan
2026-03-03 14:30:05 - Ollama - DEBUG - check_ollama - ✓ Ollama: OK (6 models)
2026-03-03 14:30:10 - Database - INFO - check_database - ✓ Database: OK
```

### 2. **سجلات الصحة**
```bash
cat logs/health_checks.log

# النتيجة:
2026-03-03 14:30:00 - HealthCheck - INFO - run_all_checks - ✅ Components Online: 4/5
2026-03-03 14:30:00 - HealthCheck - INFO - run_all_checks - 🔗 Overall Status: HEALTHY
```

### 3. **سجلات API**
```bash
tail -f logs/api_requests.log

# النتيجة:
GET    /api/unified-dashboard              200 45.23ms 127.0.0.1
POST   /api/scan                           201 1250.45ms 127.0.0.1
GET    /api/redteam/campaigns              200 120.34ms 127.0.0.1
POST   /api/auth/login                     401 50.12ms 127.0.0.1
```

### 4. **سجلات الأخطاء**
```bash
tail -f logs/errors.log

# النتيجة:
2026-03-03 14:35:00 - Ollama - ERROR - check_ollama - Connection timeout
2026-03-03 14:36:00 - Database - ERROR - check_database - Query failed
```

---

## 🔧 كيفية التكامل

### البدء التلقائي:
```python
# في app.py
from core.logging_config import setup_logging

setup_logging(log_dir="logs", level=logging.INFO)
```

### الحصول على Logger:
```python
from core.logging_config import get_logger

logger = get_logger("MyModule")
logger.info("Hello World")
logger.error("Something went wrong")
```

### استخدام Health Check:
```python
from core.health_check import health_check

# تشغيل الفحص
status = await health_check.run_all_checks()

# عرض النتيجة
print(status['overall_status'])
```

---

## 📈 الأداء

| العملية | الوقت المتوقع |
|---------|----------------|
| فحص Ollama | 100-200ms |
| فحص قاعدة البيانات | 10-50ms |
| فحص Telegram | 5-10ms |
| فحص Gemini | 5-10ms |
| فحص Redis | 50-100ms |
| **الفحص الشامل** | **250-500ms** |

---

## 🚀 الاستخدام

### الوصول إلى الواجهة:
```
http://localhost:8000/health
```

### من خلال API:
```bash
# فحص شامل
curl http://localhost:8000/api/health/status

# فحص سريع
curl http://localhost:8000/api/health/quick
```

### من القائمة الجانبية:
```
💊 حالة النظام
```

---

## 🐛 استكشاف الأخطاء

### المشكلة: Ollama لا يستجيب
```
1. تحقق من السجل: logs/health_checks.log
2. تحقق من العملية: Get-Process ollama
3. أعد تشغيل: Stop-Process ollama; Start-Process ollama
```

### المشكلة: خطأ في قاعدة البيانات
```
1. اقرأ: logs/errors.log
2. تحقق من الملف: db/cyberguard.db
3. تحقق من الأذونات
```

### المشكلة: وقت استجابة بطيء
```
1. اقرأ: logs/api_requests.log
2. لاحظ الطلبات البطيئة
3. تحقق من موارد النظام
```

---

## 📊 مثال على الاستخدام الكامل

```python
# 1. استيراد الأدوات
from core.logging_config import get_logger
from core.health_check import health_check

logger = get_logger("MyApp")

# 2. تسجيل العمليات
logger.info("Starting application...")

# 3. فحص الصحة
status = await health_check.run_all_checks()

# 4. التعامل مع النتائج
if status['overall_status'] == 'healthy':
    logger.info("✓ System is healthy")
else:
    logger.warning("⚠ System is degraded")
    for component, info in status['components'].items():
        if info['status'] != 'online':
            logger.error(f"{component}: {info.get('error')}")
```

---

## ✅ الخلاصة

| المعيار | الحالة |
|--------|--------|
| مراقبة الصحة | ✅ مُنفذة |
| سجلات شاملة | ✅ مُنفذة |
| واجهة رسومية | ✅ مُنفذة |
| API Endpoints | ✅ مُنفذة |
| توثيق | ✅ كامل |
| الاختبار | ✅ ناجح |

---

**جميع المكونات جاهزة للعمل!** 🎉

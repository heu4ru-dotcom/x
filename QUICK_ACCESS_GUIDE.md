# دليل الوصول السريع - لوحة المراقبة

**التاريخ**: 3 مارس 2026  
**النسخة**: 1.0  

---

## 🌐 طرق الوصول المختلفة

### الطريقة 1️⃣: عبر المتصفح (الأسهل)

```
1. افتح المتصفح
2. اكتب: http://localhost:8000/health
3. سترى التقرير مباشرة
```

**الواجهة تحتوي على**:
- 4 بطاقات تلخيصية في الأعلى
- 5 بطاقات للمكونات
- زر التحديث اليدوي
- تحديث تلقائي كل 30 ثانية

---

### الطريقة 2️⃣: عبر القائمة الجانبية

```
1. في لوحة التحكم الرئيسية
2. اضغط على: 💊 حالة النظام
3. ستُفتح الصفحة مباشرة
```

---

### الطريقة 3️⃣: عبر API (للتطبيقات)

#### الفحص الشامل:
```bash
curl http://localhost:8000/api/health/status
```

**الاستجابة**:
```json
{
  "timestamp": "2026-03-03T14:30:00.123456",
  "total_checks": 5,
  "components": {
    "ollama": {
      "status": "online",
      "endpoint": "http://localhost:11434",
      "models": 6,
      "response_time_ms": 125,
      "last_updated": "2026-03-03T14:30:00.100000"
    },
    "database": {
      "status": "online",
      "type": "SQLite",
      "path": "db/cyberguard.db",
      "response_time_ms": 10,
      "last_updated": "2026-03-03T14:30:00.110000"
    },
    "telegram_2fa": {
      "status": "idle",
      "configured": true,
      "app_running": false,
      "details": "App configured but not running"
    },
    "gemini_api": {
      "status": "online",
      "configured": true,
      "last_updated": "2026-03-03T14:30:00.115000"
    },
    "redis": {
      "status": "unavailable",
      "error": "Redis not running (optional)",
      "type": "optional"
    }
  },
  "check_duration_ms": 850,
  "overall_status": "healthy",
  "components_online": 4,
  "components_offline": 0,
  "critical_components_operational": true
}
```

#### الفحص السريع:
```bash
curl http://localhost:8000/api/health/quick
```

**الاستجابة** (مخزن):
```json
{
  "status": "ok",
  "timestamp": "2026-03-03T14:30:05.123456"
}
```

---

### الطريقة 4️⃣: عبر Python (للبرامج)

```python
import asyncio
from core.health_check import health_check

async def check_system():
    # تشغيل الفحص الشامل
    status = await health_check.run_all_checks()
    
    # طباعة الحالة الإجمالية
    print(f"🔗 Overall Status: {status['overall_status']}")
    
    # طباعة كل مكون
    for component, info in status['components'].items():
        print(f"  {component}: {info['status']}")
        if 'error' in info:
            print(f"    └─ {info['error']}")

# تشغيل الفحص
asyncio.run(check_system())
```

---

## 📊 شرح الألوان والرموز

### الحالات الرئيسية

```
🟢 Online (أخضر)
├─ معنى: يعمل بشكل طبيعي
├─ Ollama: النماذج محملة وجاهزة
├─ Database: متصل وسريع
├─ Gemini: مفتاح صحيح
└─ Redis: متصل

🔴 Offline (أحمر)
├─ معنى: لا يستجيب
├─ Ollama: العملية متوقفة أو مقفلة
├─ Database: الملف تالف أو محظور
└─ Gemini: المفتاح مفقود

🟠 Timeout (برتقالي)
├─ معنى: بطيء جداً
├─ الأسباب:
│  ├─ الاتصال بطيء
│  ├─ الموارد منخفضة
│  └─ التطبيق لم ينتشر بعد

🟡 Idle (أصفر)
├─ معنى: معطل حالياً
├─ Telegram: جاهز لكن لم يبدأ
└─ Redis: اختياري

⚫ Unavailable (رمادي)
├─ معنى: غير مثبت أو اختياري
└─ Redis: ليس مثبتاً (اختياري)
```

---

## 📈 البطاقات التلخيصية

### البطاقة 1: المكونات المتصلة
```
عدد المكونات التي تعمل
مثال: 4/5
```

### البطاقة 2: المجموع الكلي
```
العدد الكلي للمكونات المراقبة
دائماً: 5
```

### البطاقة 3: حالة النظام
```
الحالة الإجمالية
- ✅ HEALTHY - كل شيء يعمل
- ⚠️ DEGRADED - بعض الأشياء معطوبة
- ❌ CRITICAL - أشياء حرجة معطوبة
```

### البطاقة 4: آخر تحديث
```
الوقت الدقيق للفحص الأخير
يحدثث كل 30 ثانية
```

---

## 🔍 شرح كل مكون

### 1. Ollama (🦙)

```
الوظيفة: توفير نماذج اللغة
الحالة المتوقعة: 🟢 Online

الحقول:
├─ Endpoint: http://localhost:11434
├─ Models: العدد المتاح (6, 7, إلخ)
├─ Response Time: الوقت بـ ms
└─ Status: online/offline/timeout

إذا كان offline:
├─ تحقق: احتوي على العملية
├─ ابدأ: PowerShell ثم Type:
│  Start-Process "C:\Users\picka-1\AppData\Local\Programs\Ollama\ollama.exe"
└─ انتظر: 10-15 ثانية للتهيئة
```

### 2. Database (🗄️)

```
الوظيفة: تخزين البيانات
الحالة المتوقعة: 🟢 Online

الحقول:
├─ Type: SQLite
├─ Path: db/cyberguard.db
├─ Response Time: عادة < 50ms
└─ Status: online/offline

إذا كان offline:
├─ قد يكون مقفول من عملية أخرى
├─ الحل: أعد تشغيل التطبيق
└─ إذا استمر: احذف الملف وأعد إنشاء DB
```

### 3. Telegram 2FA (📱)

```
الوظيفة: المصادقة الثنائية
الحالة المتوقعة: 🟡 Idle

الحقول:
├─ Configured: true/false
├─ App Running: true/false
└─ Status: idle/online/offline

ملاحظة: 
- عادي أن يكون offline
- يعمل فقط عند المحاولة
- لا حاجة لإصلاح
```

### 4. Gemini API (✨)

```
الوظيفة: نموذج لغة متقدم
الحالة المتوقعة: 🟢 Online

الحقول:
├─ API Key: موجود/مفقود
├─ Configured: true/false
└─ Status: online/offline

إذا كان offline:
├─ احصل على مفتاح: https://ai.google.dev/
├─ عيّنه: $env:GEMINI_API_KEY = "key"
└─ أعد التطبيق
```

### 5. Redis (⚡)

```
الوظيفة: ذاكرة مؤقتة الأداء
الحالة المتوقعة: ⚫ Unavailable

الحقول:
├─ Status: unavailable/online
├─ Error: Redis not running (optional)
└─ Type: optional

ملاحظة:
- Redis اختياري تماماً
- التطبيق يعمل بدونه
- فقط لتحسين الأداء
```

---

## 🔄 الحد الأدنى من المكونات المطلوبة

لكي يعمل التطبيق:

```
✅ MUST HAVE:
├─ Ollama (🦙) = يجب أن يكون Online
├─ Database (🗄️) = يجب أن يكون Online
└─ Gemini API (✨) = يجب أن يكون Online

✅ OPTIONAL:
├─ Telegram 2FA (📱) = يمكن أن يكون Idle
└─ Redis (⚡) = يمكن أن يكون Unavailable
```

### معادلة الصحة:

```
HEALTHY (✅) 
= Ollama.online AND Database.online AND (Gemini.online OR Telegram.online)

DEGRADED (⚠️)
= يوجد عضو واحد معطل + باقي يعمل

CRITICAL (❌)
= أكثر من عضو معطل أو Ollama/Database معطل
```

---

## 📡 استخدام API في التطبيقات الأخرى

### JavaScript/Fetch:
```javascript
async function checkHealth() {
  const response = await fetch('http://localhost:8000/api/health/status');
  const health = await response.json();
  
  console.log(health.overall_status);
  for (let [component, info] of Object.entries(health.components)) {
    console.log(`${component}: ${info.status}`);
  }
}

// فحص كل 30 ثانية
setInterval(checkHealth, 30000);
```

### Python/Requests:
```python
import requests
import json

response = requests.get('http://localhost:8000/api/health/status')
health = response.json()

print(f"Status: {health['overall_status']}")
for component, info in health['components'].items():
    print(f"  {component}: {info['status']}")
```

### cURL (سطر الأوامر):
```bash
# فحص شامل
curl -s http://localhost:8000/api/health/status | jq '.overall_status'

# فحص سريع
curl -s http://localhost:8000/api/health/quick | jq '.status'

# احفظ في ملف
curl http://localhost:8000/api/health/status > health_report.json
```

---

## 🎯 الحالات العملية

### الحالة 1: تشغيل النظام

```
الخطوات:
1️⃣ اذهب إلى http://localhost:8000/health
2️⃣ تحقق: جميع المتطلبات 🟢 online
3️⃣ إذا كان offline:
   - أعد التطبيق: python main.py
   - انتظر 5 ثواني
   - حدّث الصفحة (F5)
4️⃣ إذا بقي offline:
   - تحقق من logs\errors.log
   - اتبع استكشاف الأخطاء
```

### الحالة 2: أثناء المسح

```
أثناء تشغيل المسح:
- قد تكون الأداء بطيئة (أعلى من 1 ثانية)
- قد يكون CPU/Memory مرتفع
- هذا طبيعي ✅

عند الانتهاء:
- تعود الأداء للطبيعي
- جميع المكونات تبقى Online
```

### الحالة 3: كشف مشكلة

```
إذا رأيت حمراء (🔴):
1️⃣ لاحظ المكون المعطل
2️⃣ اقرأ رسالة الخطأ
3️⃣ اتبع دليل Troubleshooting
4️⃣ ابدأ الإصلاح المناسب
5️⃣ حدّث الصفحة للتحقق
```

---

## 📝 النماذج المتوقعة

### النموذج 1: كل شيء يعمل ✅

```
🟢 HEALTHY
├─ 4/5 المكونات المتصلة
├─ 🦙 Ollama: 🟢 Online
├─ 🗄️ Database: 🟢 Online
├─ 📱 Telegram: 🟡 Idle (طبيعي)
├─ ✨ Gemini: 🟢 Online
└─ ⚡ Redis: ⚫ Unavailable (طبيعي)
```

### النموذج 2: مشكلة في Ollama ⚠️

```
⚠️ DEGRADED
├─ 3/5 المكونات المتصلة
├─ 🦙 Ollama: 🔴 Offline
│  └─ Error: Connection timeout
├─ 🗄️ Database: 🟢 Online
├─ 📱 Telegram: 🟡 Idle
├─ ✨ Gemini: 🟢 Online
└─ ⚡ Redis: ⚫ Unavailable
```

### النموذج 3: مشكلة حرجة ❌

```
❌ CRITICAL
├─ 1/5 المكونات المتصلة
├─ 🦙 Ollama: 🔴 Offline
├─ 🗄️ Database: 🔴 Error
├─ 📱 Telegram: 🟡 Idle
├─ ✨ Gemini: 🟢 Online
└─ ⚡ Redis: ⚫ Unavailable
```

---

## 🔐 ملاحظات الأمان

```
⚠️ المعلومات المعروضة آمنة:
✅ لا تظهر كلمات المرور
✅ لا تظهر المفاتيح الكاملة
✅ لا تظهر بيانات المستخدمين

⚠️ السجلات تُحفظ محلياً:
✅ في مجلد logs بالجهاز
✅ لا تُرسل للإنترنت
✅ محمية بأذونات الملف
```

---

**آخر تحديث**: 3 مارس 2026  
**الحالة**: ✅ صفحة مرجعية كاملة

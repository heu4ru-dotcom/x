# دليل المراقبة العملي - نظام CyberGuard-AI

**النسخة**: 1.0  
**التاريخ**: 3 مارس 2026  

---

## 🎯 البدء السريع

### الخطوة 1️⃣ - فتح لوحة الحالة
```
1. في المتصفح: http://localhost:8000/health
2. أو من القائمة الجانبية: اضغط على 💊 حالة النظام
```

### الخطوة 2️⃣ - قراءة الحالة
```
الألوان:
🟢 أخضر  = متصل وعامل بشكل طبيعي
🔴 أحمر   = غير متصل أو خطأ
🟠 برتقالي = انتهت فترة الانتظار
🟡 أصفر  = معطل (اختياري)
```

### الخطوة 3️⃣ - التحقق من السجلات
```
يفتح الـ CMD واكتب:
cd g:\shanon ai agent
dir logs\
```

---

## 📊 شرح الأيقونات والحالات

### Ollama (🦙)
```
حالة: ✅ Online
├─ Endpoint: http://localhost:11434
├─ Response Time: 125ms
└─ Models: 6

معنى: Ollama جاهز ويمكن استخدام نماذجه
```

### Database (🗄️)
```
حالة: ✅ Online
├─ Type: SQLite
└─ Response Time: 10ms

معنى: قاعدة البيانات تعمل بشكل طبيعي
```

### Telegram 2FA (📱)
```
حالة: 🟡 Idle
├─ Configured: Yes
└─ App Running: No

معنى: التطبيق جاهز لكن لم يتم تشغيله حالياً
```

### Gemini API (✨)
```
حالة: ✅ Online
└─ Configured: Yes

معنى: مفتاح Gemini موجود وصحيح
```

### Redis (⚡)
```
حالة: ⚫ Unavailable
└─ Error: Redis not running (optional)

معنى: Redis غير مثبت أو لا يعمل (اختياري)
```

---

## 📜 قراءة السجلات

### 1. السجل الرئيسي
```bash
# عرض آخر 20 سطر
tail -20 logs\cyberguard_20260303.log

# عرض مستمر
tail -f logs\cyberguard_20260303.log

# البحث عن كلمة معينة
type logs\cyberguard_20260303.log | findstr "error"
```

**أمثلة من الناتج**:
```
2026-03-03 14:30:00,000 - CyberGuard - INFO - main - 🚀 Starting CyberGuard-AI
2026-03-03 14:30:05,123 - Ollama - DEBUG - check_ollama - ✓ Ollama: 6 models available
2026-03-03 14:30:10,456 - Database - INFO - check_database - ✓ Database: Connected
2026-03-03 14:30:15,789 - HealthCheck - INFO - run_scan - 🔗 Overall Status: HEALTHY
```

### 2. سجلات الصحة
```bash
# عرض آخر فحوصات الصحة
type logs\health_checks.log

# البحث عن حالة معينة
type logs\health_checks.log | findstr "HEALTHY"
```

**الناتج**:
```
2026-03-03 14:30:00,000 - HealthCheck - INFO - run_all_checks - ✅ Components Online: 4/5
2026-03-03 14:30:00,000 - HealthCheck - INFO - run_all_checks - ❌ Components Offline: 1/5
2026-03-03 14:30:00,000 - HealthCheck - INFO - run_all_checks - 🔗 Overall Status: HEALTHY
2026-03-03 14:30:00,850 - HealthCheck - INFO - run_all_checks - ⏱️ Check Duration: 850ms
```

### 3. سجلات API
```bash
# عرض جميع طلبات API
type logs\api_requests.log

# عرض الطلبات البطيئة
type logs\api_requests.log | findstr "1000"
```

**شرح الصيغة**:
```
GET    /api/unified-dashboard              200 45.23ms 127.0.0.1
^^^^^^ ^^^^^ المسار ^^^^^^^^^^^^^^^^^^^^^^^^^^^^ ^^^ وقت ^^^
Method         Path                        Code Time   IP
```

**رموز الحالة**:
```
200-299  = ✅ نجح (أخضر في السجل)
300-399  = 🔄 إعادة التوجيه
400-499  = ⚠️ خطأ من المستخدم (أصفر في السجل)
500-599  = ❌ خطأ من السيرفر (أحمر في السجل)
```

### 4. سجلات الأخطاء
```bash
# عرض جميع الأخطاء
type logs\errors.log

# عرض الأخطاء من آخر ساعة (أبحث عن الوقت)
type logs\errors.log | findstr "14:3"
```

**الأخطاء الشائعة**:
```
❌ Connection timeout to http://localhost:11434
   → السبب: Ollama غير متصل
   → الحل: ابدأ Ollama

❌ Database locked
   → السبب: ملف قاعدة البيانات مقفل
   → الحل: أغلق البرنامج وافتحه مجدداً

❌ Invalid API key
   → السبب: مفتاح Gemini غير صحيح
   → الحل: تحقق من متغيرات البيئة
```

---

## 🔍 كيفية تشخيص المشاكل

### المشكلة: Ollama يظهر "offline"

**الخطوة 1**: تحقق من السجل
```bash
type logs\errors.log | findstr "ollama"
```

**الخطوة 2**: تحقق من العملية
```bash
Get-Process ollama -ErrorAction SilentlyContinue
```

**الخطوة 3**: أعد التشغيل
```bash
Stop-Process -Name ollama -Force
Start-Process "C:\Users\picka-1\AppData\Local\Programs\Ollama\ollama.exe" -ArgumentList "serve"
```

**الخطوة 4**: انتظر 5 ثواني وتحديث الصفحة

---

### المشكلة: قاعدة البيانات تعرض خطأ

**الخطوة 1**: اقرأ الخطأ
```bash
type logs\errors.log | findstr "database"
```

**الخطوة 2**: تحقق من الملف
```bash
ls db\
```

**الخطوة 3**: تحقق من الأذونات
```bash
Get-Acl db\cyberguard.db
```

---

### المشكلة: استجابة بطيئة

**الخطوة 1**: اقرأ السجلات البطيئة
```bash
type logs\api_requests.log | findstr "5000"  # أبطأ من 5 ثواني
```

**الخطوة 2**: تحقق من الموارد
```bash
Get-Process | Where-Object Name -eq "python" | Select Handles, Memory
```

**الخطوة 3**: أعد تشغيل التطبيق
```bash
# من داخل مجلد المشروع
python main.py
```

---

## 📊 أمثلة عملية

### مثال 1: الفحص الصباحي

```bash
# 1. افتح PowerShell
# 2. انتقل للمشروع
cd g:\shanon ai agent

# 3. اقرأ الحالة الأخيرة
type logs\health_checks.log

# الناتج المتوقع:
# ✅ Components Online: 5/5
# ❌ Components Offline: 0/5
# 🔗 Overall Status: HEALTHY
```

### مثال 2: تتبع المشكلة

```bash
# افترض أن Ollama فقد الاتصال

# 1. افتح الواجهة
http://localhost:8000/health

# 2. سترى:
# Ollama: 🔴 offline
# أو: 🟠 timeout

# 3. اقرأ السجل
type logs\health_checks.log | findstr "ollama"

# 4. الناتج:
# ❌ Ollama: timeout (connection to localhost:11434 failed)

# 5. أعد تشغيل Ollama
Stop-Process -Name ollama -Force
Start-Process "C:\Users\picka-1\AppData\Local\Programs\Ollama\ollama.exe"

# 6. انتظر وتحديث الصفحة
```

### مثال 3: تتبع الطلبات البطيئة

```bash
# سترى في الواجهة أن الاستجابة بطيئة

# 1. اقرأ API log
type logs\api_requests.log

# 2. ابحث عن الطلبات > 1000ms
# GET /api/scan 500 2350.45ms 127.0.0.1
#        ^^^^^^ الطلب البطيء (2.3 ثانية)

# 3. تحقق من قاعدة البيانات
type logs\errors.log | findstr "database"

# 4. إذا كان السبب قاعدة البيانات، قد تحتاج:
# - تحسين الاستعلام
# - فهرسة البيانات
# - تنظيف قاعدة البيانات القديمة
```

---

## 🎛️ الخيارات المتقدمة

### تغيير مستوى تسجيل الأخطاء

```python
# في app.py
setup_logging(log_dir="logs", level=logging.DEBUG)
# أو
setup_logging(log_dir="logs", level=logging.WARNING)
```

**المستويات**:
```
DEBUG   = معلومات تفصيلية (جميع العمليات)
INFO    = معلومات عامة (الحالات المهمة)
WARNING = تحذيرات (مشاكل محتملة)
ERROR   = أخطاء (مشاكل فعلية)
```

### إضافة سجل مخصص

```python
from core.logging_config import get_logger

# إنشاء logger جديد
logger = get_logger("MyScan")

# استخدامه
logger.info("Starting custom scan...")
logger.error("Scan failed!")
```

---

## 🛠️ الصيانة الدورية

### أسبوعي:
```bash
# تحقق من حجم السجلات
dir logs\ | Select Mode, LastWriteTime, Length
```

### شهري:
```bash
# احذف السجلات القديمة (إذا احتاج)
Remove-Item logs\cyberguard_20260101.log
```

### عند المشاكل:
```bash
# اجمع جميع السجلات في ملف
Compress-Archive -Path logs\ -DestinationPath logs_backup_$(Get-Date -Format yyyyMMdd).zip
```

---

## ✅ نقاط مهمة

| النقطة | الشرح |
|--------|-------|
| 🔄 التحديث التلقائي | الواجهة تتحدث كل 30 ثانية |
| 📝 السجلات الدورية | تتدوير تلقائياً عند امتلاء |
| 🔐 الأمان | لا تسجل البيانات البطاقات |
| 📊 الأداء | فحص شامل < 500ms |
| 🌐 RTL Support | واجهة عربية كاملة |

---

## 📞 الدعم الفني

في حالة مشكلة:

1. ✅ تحقق من `/health` في المتصفح
2. ✅ اقرأ `logs/errors.log`
3. ✅ تحقق من `logs/api_requests.log`
4. ✅ أعد تشغيل المكون المعطوب
5. ⏱️ انتظر 5-10 ثواني
6. 🔄 حدّث الصفحة

**إذا استمرت المشكلة**: احفظ السجلات وتواصل مع الفريق التقني.

---

**آخر تحديث**: 3 مارس 2026  
**الحالة**: ✅ جاهز للعمل

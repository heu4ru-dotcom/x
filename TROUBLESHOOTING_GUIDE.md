# دليل السيناريوهات والحلول - نظام المراقبة

**التاريخ**: 3 مارس 2026  
**النسخة**: 1.0  

---

## 🚨 السيناريوهات الشائعة والحلول

### السيناريو 1️⃣: جميع المكونات تظهر "offline"

**⚠️ المشكلة**:
```
🔴 Ollama: offline
🔴 Database: offline
🔴 Telegram: offline
🔴 Gemini: offline
🔴 Redis: offline
```

**🔍 التشخيص**:
```
احتمالاً التطبيق الرئيسي لا يعمل
```

**✅ الحل**:
```bash
# 1. تحقق من التطبيق
Get-Process -Name python | Where-Object CommandLine -Like "*main.py*"

# إذا لم يظهر، ابدأ التطبيق
cd g:\shanon ai agent
python main.py

# 2. انتظر 5 ثواني
# 3. حدّث الصفحة في المتصفح
```

---

### السيناريو 2️⃣: Ollama يظهر "timeout"

**⚠️ المشكلة**:
```
🟠 Ollama: timeout
   └─ Error: Connection timeout to localhost:11434
```

**🔍 التشخيص**:
```
احتمالاً:
- Ollama لم يبدأ
- Ollama بطيء جداً
- رقم المنفذ مختلف
```

**✅ الحل**:
```bash
# 1. تحقق من Ollama
Get-Process ollama -ErrorAction SilentlyContinue

# إذا لم يظهر، ابدأه
Start-Process "C:\Users\picka-1\AppData\Local\Programs\Ollama\ollama.exe" -ArgumentList "serve"

# 2. انتظر 10 ثواني للتهيئة
# 3. اختبر الاتصال
curl http://localhost:11434/api/tags

# 4. حدّث الصفحة
```

---

### السيناريو 3️⃣: قاعدة البيانات تعرض "error"

**⚠️ المشكلة**:
```
🔴 Database: error
   └─ Error: Database locked
```

**🔍 التشخيص**:
```
احتمالاً:
- ملف DB مقفول من عملية أخرى
- مشكلة في الأذونات
- الملف تالف
```

**✅ الحل**:
```bash
# 1. أوقف التطبيق الرئيسي
# (اضغط Ctrl+C في نافذة الـ Terminal)

# 2. تحقق من العمليات اللي تستخدم الـ DB
Get-Process | Where-Object Handles -gt 100

# 3. احذف ملفات البيانات المؤقتة
Remove-Item db\-*.db -Force -ErrorAction SilentlyContinue

# 4. أعد تشغيل التطبيق
python main.py

# 5. انتظر وحدّث الصفحة
```

---

### السيناريو 4️⃣: Gemini يظهر "offline"

**⚠️ المشكلة**:
```
🔴 Gemini: offline
   └─ Error: Invalid API key or not configured
```

**🔍 التشخيص**:
```
احتمالاً:
- لا يوجد مفتاح API
- المفتاح غير صحيح
- المفتاح منتهي الصلاحية
```

**✅ الحل**:
```bash
# 1. تحقق من المتغير
$env:GEMINI_API_KEY

# إذا كان فارغاً:
# 2. احصل على مفتاح جديد من:
#    https://ai.google.dev/

# 3. عيّنه
$env:GEMINI_API_KEY = "your-api-key-here"

# أو في ملف البيئة
echo "GEMINI_API_KEY=your-key" >> .env

# 4. أعد تشغيل التطبيق
```

---

### السيناريو 5️⃣: Redis يظهر "unavailable"

**⚠️ المشكلة**:
```
⚫ Redis: unavailable
   └─ Error: Redis not running (optional)
```

**🔍 التشخيص**:
```
Redis اختياري - لا حاجة لخطأ
```

**✅ الحل**:
```
لا تحتاج لفعل شيء!
Redis متقدم وليس ضروري للتشغيل الأساسي.

إذا أردت استخدامه:
1. ثبت Redis: choco install redis-64
2. ابدأه: redis-server
3. سيتم التعرف عليه تلقائياً
```

---

## 🔄 الحالات المعقدة

### الحالة 1: تطبيق بطيء جداً

**⚠️ الأعراض**:
```
- استجابة API > 5 ثواني
- الواجهة تتحرك ببطء
- السجلات تظهر أوقات استجابة عالية
```

**🔍 التشخيص**:
```bash
# 1. اقرأ API logs البطيئة
type logs\api_requests.log | findstr "3000"  # أبطأ من 3 ثواني

# 2. تحقق من قاعدة البيانات
type logs\errors.log | findstr "database"

# 3. تحقق من الذاكرة
Get-Process python | Select CPU, Memory
```

**✅ الحل**:
```
1. ربما قاعدة البيانات كبيرة جداً
   → احذف السجلات القديمة
   
2. ربما يوجد استعلام معقد
   → أضف فهرسة
   
3. ربما لا توجد موارد كافية
   → أغلق البرامج الأخرى
   
4. ربما Ollama يقوم بعملية ثقيلة
   → انتظر أو أعد تشغيله
```

---

### الحالة 2: خطأ يتكرر بعد كل استجابة

**⚠️ الأعراض**:
```
في السجل ترى الخطأ يتكرر كل ثانية:
ERROR: Connection timeout
ERROR: Connection timeout
ERROR: Connection timeout
```

**🔍 التشخيص**:
```
احتمالاً Ollama لا يستجيب وتطبيق يحاول الاتصال مراراً
```

**✅ الحل**:
```bash
# 1. أوقف التطبيق (Ctrl+C)
# 2. أعد تشغيل Ollama
Stop-Process -Name ollama
Start-Process "C:\Users\picka-1\AppData\Local\Programs\Ollama\ollama.exe"

# 3. انتظر 15 ثانية (اختبار Ollama)
Start-Sleep -Seconds 15

# 4. ابدأ التطبيق
python main.py

# 5. راقب السجل
tail -f logs\errors.log
```

---

## 🛠️ إصلاحات سريعة

### الإصلاح الأول: القتل والإعادة
```bash
# 1. أغلق كل شيء
Get-Process python | Stop-Process -Force
Get-Process ollama | Stop-Process -Force

# 2. انتظر قليلاً
Start-Sleep -Seconds 2

# 3. ابدأ من جديد
cd g:\shanon ai agent
python main.py
```

### الإصلاح الثاني: تنظيف السجلات
```bash
# إذا امتلأت السجلات:
Clear-Content logs\*.log -Force

# أو احفظ نسخة وابدأ جديد
Rename-Item logs\ logs_backup_$(Get-Date -Format yyyyMMdd_HHmm)
mkdir logs
```

### الإصلاح الثالث: إعادة تعيين قاعدة البيانات
```bash
# ⚠️ تحذير: هذا سيحذف جميع البيانات!

# 1. أوقف التطبيق
# 2. احذف البيانات
Remove-Item db\cyberguard.db

# 3. أعد التطبيق (سينشئ DB جديد)
python main.py
```

---

## 📊 جدول المشاكل والحلول السريعة

| المشكلة | السبب المحتمل | الحل السريع |
|--------|--------------|----------|
| كل المكونات offline | التطبيق متوقف | `python main.py` |
| Ollama timeout | Ollama متوقف | بدء Ollama |
| Database error | ملف مقفول | إعادة التطبيق |
| Gemini offline | مفتاح مفقود | ضبط المتغير |
| بطيء جداً | موارد منخفضة | تقليل العمليات |
| أخطاء تكرارية | حلقة إعادة محاولة | إعادة Ollama |

---

## 🔔 التنبيهات المهمة

### ⚠️ تحذير 1: لا تحذف logs مباشرة
```
❌ لا تفعل: Remove-Item logs\*
✅ افعل: احفظ نسخة أولاً
Rename-Item logs logs_backup
mkdir logs
```

### ⚠️ تحذير 2: Ollama قد يحتاج وقت
```
عند بدء Ollama:
- أول 3 ثواني: تهيئة
- 3-8 ثواني: تحميل النماذج
- بعد 8 ثواني: جاهز

لا تعيد التشغيل سريعاً جداً!
```

### ⚠️ تحذير 3: قاعدة البيانات حساسة
```
إذا حذفت DB:
- ستفقد جميع الفحوصات القديمة
- ستفقد التقارير السابقة
- احفظ نسخة احتياطية أولاً
```

---

## 📝 نموذج تقرير المشكلة

عند حدوث مشكلة، اجمع هذه المعلومات:

```
1️⃣ ما هي الأعراض بالضبط؟
   مثال: Ollama يظهر offline

2️⃣ متى بدأت المشكلة؟
   مثال: بعد إعادة تشغيل النظام

3️⃣ ماذا تقول السجلات؟
   اقرأ: logs\errors.log

4️⃣ ما هي خطوات الاختبار؟
   curl http://localhost:11434/api/tags

5️⃣ هل المشكلة مستمرة؟
   التحكم: أغلق واستأنف
```

---

## 🚀 أفضل الممارسات

### يومياً:
```bash
# 1. تحقق من الصحة
curl http://localhost:8000/api/health/status

# 2. اقرأ السجل
type logs\cyberguard_*.log | tail -50
```

### أسبوعياً:
```bash
# 3. احفظ نسخة احتياطية من السجلات
Compress-Archive logs\ -DestinationPath backup_$(Get-Date -Format yyyyMMdd).zip

# 4. امسح السجلات القديمة
Remove-Item logs\*.log
```

### شهرياً:
```bash
# 5. تحقق من حجم قاعدة البيانات
(Get-Item db\cyberguard.db).Length / 1MB

# 6. إذا كانت > 100MB، قد تحتاج تحسين
```

---

## 📞 الخطوات التصعيدية

### المستوى 1: تجربة بسيطة
```
✅ شغّل الصفحة
✅ حدّث الصفحة
✅ انتظر 5 ثواني
```

### المستوى 2: تشخيص
```
✅ اقرأ السجلات
✅ اختبر الاتصالات
✅ تحقق من العمليات
```

### المستوى 3: إصلاح
```
✅ أعد التطبيق
✅ أعد Ollama
✅ امسح البيانات المؤقتة
```

### المستوى 4: خطير
```
⚠️ احذف ملفات النظام فقط (logs)
⚠️ إذا لزم الأمر احذف DB
⚠️ احفظ نسخة قبل الحذف
```

---

## ✅ قائمة التحقق النهائية

عند انتهاء الإصلاح:

```
☐ الواجهة تفتح: http://localhost:8000/health
☐ جميع المكونات تظهر بألوان صحيحة
☐ السجلات لا تظهر أخطاء جديدة
☐ الاستجابة < 500ms
☐ التطبيق يعمل بدون أخطاء متكررة
☐ البيانات محفوظة بشكل صحيح
```

---

**آخر تحديث**: 3 مارس 2026  
**الحالة**: ✅ جاهز للاستخدام

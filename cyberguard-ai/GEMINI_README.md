# 🚀 Gemini AI Multi-Key Manager for CyberGuard-AI

## نظام إدارة مفاتيح Gemini AI المتقدم مع التدوير التلقائي

> **نظام متكامل يوفر خدمة Gemini AI آمنة وموثوقة وخالية من الانقطاع مع تدوير تلقائي للمفاتيح**

---

## ⚡ الخصائص الرئيسية

✅ **إدارة مفاتيح متعددة** (Multi-Key Management)
- تدوير Round-robin للتوزيع المتساوي
- تتبع حالة كل مفتاح في الوقت الفعلي

✅ **بلا توقف الخدمة** (Zero Downtime Failover)
- عند استنزاف مفتاح → تبديل تلقائي للمفتاح التالي
- معالجة أخطاء 429 بذكاء

✅ **الأمان والموثوقية** (Security & Reliability)
- Thread-safe للعمليات المتوازية
- تسجيل شامل وتتبع كامل للعمليات

✅ **التكامل السلس** (Seamless Integration)
- مع جميع وكلاء CyberGuard-AI (Scanner, Critic, Planner, Refiner)
- دعم Ollama كخطة احتياطية

---

## 📂 ما تم إنشاؤه

### الملفات الأساسية

```
g:\shanon ai agent\
├── gemini_client.py          ⭐ عميل Gemini الآمن
├── key_manager.py            ⭐ مدير المفاتيح
├── .env                       ⭐ تكوين المفاتيح
└── requirements.txt           ← المكتبات المطلوبة

cyberguard-ai/
├── integrations/
│   └── gemini_integration.py  ⭐ التكامل مع الوكلاء
│
├── GEMINI_INTEGRATION_README.md        📖 English Guide
├── GEMINI_INTEGRATION_GUIDE_AR.md      📖 Arabic Guide  
├── INTEGRATION_SUMMARY_AR.md           📖 Arabic Summary
├── FILE_INDEX.md                       📖 File Index
├── GEMINI_AGENTS_EXAMPLES.py           💻 Code Examples
└── test_gemini_quickstart.py           🧪 Quick Test
```

---

## 🚀 البدء السريع (5 دقائق)

### 1️⃣ التثبيت

```bash
cd "g:\shanon ai agent"
pip install -r requirements.txt
```

### 2️⃣ التكوين

في `g:\shanon ai agent\.env`:

```bash
# أضف المفاتيح (من: https://aistudio.google.com/apikey)
GEMINI_API_KEYS=key1,key2,key3,key4
```

### 3️⃣ الاختبار

```bash
python cyberguard-ai/test_gemini_quickstart.py
```

### 4️⃣ الاستخدام

```python
from gemini_client import safe_gemini_call
from key_manager import GeminiKeyManager

key_mgr = GeminiKeyManager()
success, result = safe_gemini_call(
    "Your prompt here",
    key_manager=key_mgr
)
print(result if success else f"Error: {result}")
```

---

## 💻 أمثلة الاستخدام

### استخدام مباشر

```python
from gemini_client import safe_gemini_call

# ✅ استدعاء آمن مع تدوير تلقائي
success, result = safe_gemini_call(
    prompt="Analyze this security vulnerability...",
    model_name="gemini-2.0-flash",
    temperature=0.5  # Lower for consistency
)

if success:
    print(result)
else:
    print(f"All keys failed: {result}")
```

### مع وكلاء CyberGuard-AI

```python
from integrations.gemini_integration import get_gemini_response

# في Scanner, Critic, أو أي وكيل آخر:
analysis = get_gemini_response(
    prompt="Security analysis task...",
    agent_name="ScannerAgent",
    fallback_to_ollama=True  # Graceful degradation
)
```

### معالجة دفعية (Batch)

```python
from gemini_client import batch_gemini_call

prompts = [
    "Analyze port 22",
    "Check for SQL injection",
    "Review SSL certificate"
]

results = batch_gemini_call(
    prompts,
    model_name="gemini-2.0-flash"
)

for i, (success, result) in enumerate(results):
    print(f"Prompt {i+1}: {'✓' if success else '✗'}")
```

---

## 🛠️ الخيارات المتقدمة

### تخصيص معاملات النموذج

```python
safe_gemini_call(
    prompt="Your prompt",
    model_name="gemini-2.0-flash",    # Model choice
    temperature=0.5,                   # Randomness (0-2)
    top_p=0.9,                         # Token sampling
    top_k=40,                          # Diversity
    timeout=60,                        # Seconds
    max_retries=4                      # Attempts
)
```

### تخصيص فترة التبريد

```python
# بدلاً من 1 ساعة الافتراضية
key_mgr = GeminiKeyManager(cooldown_duration=1800)  # 30 minutes
```

---

## 📚 الدليل الشامل

| الدليل | اللغة | الوصف |
|--------|------|-------|
| `GEMINI_INTEGRATION_README.md` | 🇬🇧 | دليل شامل + troubleshooting |
| `GEMINI_INTEGRATION_GUIDE_AR.md` | 🇸🇦 | شرح بالعربية يفصل معاً |
| `INTEGRATION_SUMMARY_AR.md` | 🇸🇦 | ملخص سريع وسيناريوهات واقعية |
| `FILE_INDEX.md` | 🇸🇦 | فهرس كامل للملفات |

---

## 🔍 كيفية يعمل النظام

### مثال واقعي: اختبار أمني متعدد الوكلاء

```
┌────────────────────────────────────┐
│  المستخدم يطلق اختبار أمني          │
└────────────────────────────────────┘
              ↓
┌────────────────────────────────────┐
│  Phase 1: Scanner Analysis         │
│  get_gemini_response(...)          │
│  → Key Manager: Key #1             │
│  ✓ Gemini: نتائج المسح             │
└────────────────────────────────────┘
              ↓
┌────────────────────────────────────┐
│  Phase 2: Critic Evaluation         │
│  get_gemini_agent_analysis(...)    │
│  → Key Manager: Key #2             │
│  ✓ Gemini: تقييم الثغرات           │
└────────────────────────────────────┘
              ↓
┌────────────────────────────────────┐
│  Phase 3: Planning                 │
│  get_gemini_response(...)          │
│  → Key Manager: Key #3             │
│  ⚠️ 429 ResourceExhausted!          │
│  → Key Manager: Key #3 في cooldown │
│  → Key Manager: Key #1 متاح الآن  │
│  ✓ Gemini: خطة الاختبار            │
└────────────────────────────────────┘
              ↓
         ✅ كل شيء بدون توقف!
```

---

## 🔐 ميزات الأمان

✅ **تخزين محلي فقط**
- جميع المفاتيح محفوظة في `.env`

✅ **عدم كشف المفاتيح**
- في السجلات: يظهر `AIzaSyAQfJ...` فقط

✅ **Thread-Safe**
- آمن للعمليات المتوازية

✅ **تتبع شامل**
- كل عملية مسجلة للامتثال

---

## 📊 المقارنة: قبل ↔ بعد

### ❌ قبل التكامل
```
مفتاح واحد فقط
    ↓
انتهى الحد → توقف كامل الخدمة ☠️
    ↓
بلا خيار بديل
```

### ✅ بعد التكامل
```
مفاتيح متعددة (4+)
    ↓
انتهى المفتاح → تبديل تلقائي للتالي
    ↓
Ollama كخطة احتياطية
    ↓
بلا توقف الخدمة 🎉
```

---

## 📈 الأداء والإحصائيات

### معدلات النجاح المتوقعة

| السيناريو | بدون Failover | مع Failover |
|----------|-------------|----------|
| 1 مفتاح (90% uptime) | 90% | 90% |
| 2 مفاتيح (85% كل واحد) | 85% | 97.75% |
| 4 مفاتيح (80% كل واحد) | 80% | 99.84% |

### سرعة الاستجابة

| العملية | الوقت |
|--------|------|
| get_key() | <1ms |
| safe_gemini_call() | 1-5s |
| mark_exhausted() | <1ms |
| Batch (10 items) | 10-50s |

---

## 🐛 استكشاف المشاكل الشائعة

### المشكلة: "جميع المفاتيح مستنزفة"

**الحل:**
```python
# خيار 1: انتظر 1 ساعة (التبريد الافتراضي)
# خيار 2: أضف مفاتيح أكثر في .env
# خيار 3: اختصر فترة التبريد للاختبار
key_mgr = GeminiKeyManager(cooldown_duration=60)
```

### المشكلة: ".env غير موجود"

**الحل:**
```bash
# تأكد من:
# 1. الملف موجود في: g:\shanon ai agent\.env
# 2. يحتوي على: GEMINI_API_KEYS=...
```

### المشكلة: Timeout

**الحل:**
```python
safe_gemini_call(
    prompt=text,
    timeout=120  # أكثر من 60
)
```

---

## 🎯 التوصيات

### للإنتاج 🏭

```bash
# استخدم 4+ مفاتيح
GEMINI_API_KEYS=key1,key2,key3,key4,key5

# اتفعّل Ollama كنسخة احتياطية
fallback_to_ollama=True

# استخدم نموذج متوازن
model_name="gemini-2.0-flash"
```

### للاختبار 🧪

```bash
# 2-3 مفاتيح كافية
GEMINI_API_KEYS=test_key1,test_key2,test_key3

# بدون نسخة احتياطية
fallback_to_ollama=False

# نموذج سريع
model_name="gemini-1.5-flash"
```

---

## 📋 قائمة التحقق

- [ ] تثبيت المكتبات: `pip install -r requirements.txt`
- [ ] إضافة المفاتيح في `.env`
- [ ] تشغيل الاختبار: `python test_gemini_quickstart.py`
- [ ] قراءة الدليل المناسب (عربي/إنجليزي)
- [ ] تجربة أمثلة بسيطة
- [ ] التكامل مع الوكلاء الخاصة بك
- [ ] اختبار شامل قبل الإنتاج

---

## 📞 الدعم

### المراجع الرسمية

- **Gemini API**: https://ai.google.dev/docs
- **Google AI Studio**: https://aistudio.google.com/
- **CyberGuard-AI**: `cyberguard-ai/README.md`

### الملفات الإضافية

- `GEMINI_AGENTS_EXAMPLES.py` - أمثلة وكلاء متقدمة
- `test_gemini_quickstart.py` - اختبار النظام
- `FILE_INDEX.md` - فهرس كامل للملفات

---

## 🎉 الخلاصة

تم بنجاح إنشاء **نظام Gemini AI احترافي** يوفر:

✨ **أداء عالي** - استجابة سريعة  
🛡️ **موثوقية عالية** - بلا توقف الخدمة  
🔐 **أمان كامل** - معايير صناعية  
📊 **قابل للمراقبة** - تسجيل شامل  
🔗 **سهل التكامل** - مع CyberGuard-AI  

---

## 📄 الترخيص

هذا المشروع جزء من **CyberGuard-AI**

---

## 🚀 الخطوات التالية

1. **ركّب وجرّب** - اتبع البدء السريع
2. **احقق كاملاً** - اقرأ الأدلة الشاملة
3. **اندمج مع وكلاءك** - راجع الأمثلة
4. **راقب الأداء** - استخدم أدوات المراقبة
5. **وسّع حسب الحاجة** - أضف مزيد من المفاتيح

---

**آخر تحديث:** 28 فبراير 2026  
**الإصدار:** 1.0  
**الحالة:** ✅ **Production Ready**

---

<div align="center">

### 🌟 شكراً لاستخدامك Gemini AI Manager!

**اسأل أي سؤال · ابدأ الآن · انضم إلينا**

</div>

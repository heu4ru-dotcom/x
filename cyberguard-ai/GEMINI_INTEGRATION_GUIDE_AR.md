# Gemini API Integration with CyberGuard-AI

## نظرة عامة

تم دمج نظام **Gemini API AI** مع **CyberGuard-AI** لتوفير:

✅ **إدارة مفاتيح متعددة** (Multiple API Keys)  
✅ **تدوير تلقائي للمفاتيح** (Automatic Key Rotation)  
✅ **بلا توقف الخدمة** (Zero Downtime)  
✅ **آمن للاستخدام المتوازي** (Thread-Safe)  
✅ **تتبع كامل** (Audit Logging)  

---

## البنية المعمارية

```
Projects/
├── gemini_client.py          ← العميل الذكي مع إدارة المفاتيح
├── key_manager.py            ← مدير المفاتيح والتدوير التلقائي
├── .env                      ← تكوين المفاتيح
│
└── cyberguard-ai/
    ├── integrations/
    │   └── gemini_integration.py   ← التكامل مع الوكلاء
    │
    ├── agents/
    │   ├── scanner.py              ← استخدام Gemini للتحليل
    │   ├── critic.py               ← التقييم الذكي
    │   ├── planner.py              ← التخطيط الأمني
    │   └── refiner.py              ← التحسين والتنقيح
    │
    └── .env                        ← تكوين CyberGuard
```

---

## خطوات الإعداد

### 1. تثبيت المكتبات المطلوبة

```bash
cd g:\shanon ai agent
pip install -r requirements.txt
```

**المكتبات المثبتة:**
```
google-generativeai>=0.5.0
python-dotenv>=1.0.0
```

### 2. إعداد المفاتيح في `.env`

في `g:\shanon ai agent\.env`:

```bash
# الخيار 1: مفاتيح متعددة (الموصى بها)
GEMINI_API_KEYS=AIzaSyAQfJL...,AIzaSyBz4Yf...,AIzaSyDg7UW...,AIzaSyCRjVf...

# أو الخيار 2: مفتاح واحد
GEMINI_API_KEY=AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo
```

**الحصول على المفاتيح:**
1. اذهب إلى: https://aistudio.google.com/apikey
2. انقر على "Create API Key"
3. انسخ المفتاح

### 3. تكوين CyberGuard-AI

في `g:\shanon ai agent\cyberguard-ai\.env`:

```bash
# اختياري: استخدام Gemini كنموذج افتراضي
MODEL_NAME=gemini-2.0-flash

# أو للأداء المحسّن (2x أسرع):
MODEL_NAME=gemini-1.5-flash
```

---

## الاستخدام

### استخدام بسيط (Direct)

```python
from gemini_client import safe_gemini_call
from key_manager import GeminiKeyManager

# تهيئة مدير المفاتيح
key_mgr = GeminiKeyManager()

# استدعاء Gemini بأمان
success, result = safe_gemini_call(
    "أين عاصمة مصر؟",
    key_manager=key_mgr,
    model_name="gemini-1.5-flash"
)

if success:
    print(result)
else:
    print(f"Error: {result}")
```

### الاستخدام مع وكلاء CyberGuard

```python
from integrations.gemini_integration import get_gemini_response

# في أي وكيل (Scanner, Critic, Planner, etc)
response = get_gemini_response(
    prompt="تحليل الثغرات الأمنية...",
    agent_name="CriticAgent",
    model_name="gemini-2.0-flash"
)

print(response)
```

### معالجة الدفعات (Batch Processing)

```python
from gemini_client import batch_gemini_call

prompts = [
    "تحليل المنفذ 22",
    "فحص XSS",
    "اختبار SQLi"
]

results = batch_gemini_call(
    prompts,
    model_name="gemini-2.0-flash"
)

for i, (success, result) in enumerate(results):
    print(f"Prompt {i+1}: {'✓' if success else '✗'}")
```

---

## استخدام متقدم

### تخصيص معاملات النموذج

```python
success, result = safe_gemini_call(
    prompt="السؤال هنا",
    model_name="gemini-2.0-flash",
    temperature=0.5,      # أقل عشوائية (للتحليل)
    top_p=0.9,           # أكثر تنوعاً
    top_k=40,            # تنويع القيم العليا
    timeout=60           # مهلة 60 ثانية
)
```

### نسخ احتياطي إلى Ollama

```python
from integrations.gemini_integration import get_gemini_response

# إذا فشل كل من Gemini، احتفظ بـ Ollama كخطة احتياطية
response = get_gemini_response(
    prompt="تحليل الثغرات",
    agent_name="ScannerAgent",
    fallback_to_ollama=True  # ✓ استخدم Ollama إذا فشل Gemini
)
```

### عرض حالة المفاتيح

```python
from integrations.gemini_integration import get_key_status

status = get_key_status()
for key_id, info in status.items():
    print(f"Key {key_id[:10]}...")
    print(f"  Available: {info['available']}")
    print(f"  Exhausted: {info['exhausted']}")
    print(f"  Cooldown: {info['cooldown_remaining']:.0f}s")
```

### إعادة تعيين مفتاح يدويًا

```python
from integrations.gemini_integration import reset_key

# في حالة الحاجة للاختبار أو الاسترجاع اليدوي
reset_key("AIzaSyAQfJLDIZcvKrRrzeR0D4-pql1c6dP6sdo")
```

---

## كيفية العمل التلقائي

### سيناريو: ما يحدث عند استنزاف مفتاح؟

```
[1] السؤال يأتي → Scanner Agent
    ↓
[2] يطلب Key Manager مفتاح → Key #1 متاح
    ↓
[3] يُرسل إلى Gemini مع المفتاح #1
    ↓
[4] الخادم يرد: 429 Resource Exhausted (انتهى الحد)
    ↓
[5] mark_exhausted() → يضع المفتاح #1 في cooldown لـ 1 ساعة
    ↓
[6] يطلب Key Manager مفتاح جديد → Key #2 متاح
    ↓
[7] يُرسل إلى Gemini مع المفتاح #2 ✓ نجح!
    ↓
[8] الوكيل يحصل على الرد بدون انقطاع ✓
```

---

## مثال عملي متكامل

### السيناريو: اختبار أمني متعدد الوكلاء

```python
from integrations.gemini_integration import (
    get_gemini_response,
    get_gemini_agent_analysis,
    get_key_status
)

# ============= المرحلة 1: المسح ==================
print("[Phase 1] Scanning target...")
scanner_prompt = """
نتائج المسح:
- Port 22: SSH (OpenSSH 7.4)
- Port 80: HTTP (Apache 2.4.6)
- Port 443: HTTPS (nginx 1.14)

قم بتحليل الثغرات.
"""

scan_result = get_gemini_response(
    prompt=scanner_prompt,
    agent_name="ScannerAgent"
)
print(f"Scanner: {scan_result[:200]}...\n")

# ============= المرحلة 2: النقد والتقييم ==================
print("[Phase 2] Critic evaluation...")
critic_context = f"""
نتائج المسح: {scan_result}

الآن قيّم الخطورة والأولويات.
"""

critic_result = get_gemini_agent_analysis(
    task="Evaluate Vulnerabilities",
    task_context=critic_context,
    agent_name="CriticAgent"
)
print(f"Critic: {critic_result[:200]}...\n")

# ============= المرحلة 3: المراقبة ==================
print("[Phase 3] Key Status Check...")
status = get_key_status()
print(f"Keys Available: {sum(1 for k in status.values() if k['available'])}/{len(status)}")
```

---

## استكشاف الأخطاء

### المشكلة: جميع المفاتيح "مستنزفة"

**السبب:** اصطدمت جميع المفاتيح بحد الاستخدام.

**الحل:**
1. انتظر ساعة (1 ساعة تبريد افتراضي)
2. أو أضف مفاتيح إضافية في `.env`:
   ```bash
   GEMINI_API_KEYS=key1,key2,key3,key4,key5,key6
   ```

### المشكلة: "GEMINI_API_KEYS غير معرّف"

**السبب:** المتغير البيئي غير موجود.

**الحل:**
```bash
# تأكد من وجود `.env` في الوسط الصحيح:
g:\shanon ai agent\.env

# وأنه يحتوي على:
GEMINI_API_KEYS=your_key_here
```

### المشكلة: timeout في الطلب

**السبب:** الشبكة بطيئة أو الخادم مشغول.

**الحل:**
```python
# زيادة وقت الانتظار
success, result = safe_gemini_call(
    prompt="...",
    timeout=120  # ← 120 ثانية بدلاً من 60
)
```

---

## الأداء والضبط الدقيق

### نصائح لتحسين السرعة

| الخيار | الفائدة | الوقت |
|--------|--------|-------|
| `gemini-1.5-flash` | أسرع وأرخص | ~1-2s |
| `gemini-2.0-flash` | توازن جيد | ~2-3s |
| `gemini-2.0-pro` | الأفضل والأبطأ | ~3-5s |

### توصيات حسب الاستخدام

```python
# للمسح السريع:
model_name="gemini-1.5-flash"

# للتحليل الدقيق:
model_name="gemini-2.0-flash"

# للتقارير المتقدمة:
model_name="gemini-2.0-pro"
```

---

## الأمان والامتثال

✅ **بلا تخزين على الإنترنت**: جميع المفاتيح محلية في `.env`  
✅ **لا توجد سجلات مباشرة للمفاتيح**: المفاتيح مخفية في السجلات  
✅ **Thread-Safe**: آمن للاستخدام المتوازي  
✅ **قابل للتدقيق**: جميع الطلبات مسجلة  

---

## الأسئلة المكررة

**س: هل أحتاج مفاتيح متعددة؟**

ج: لا، لكنها موصى بها للإنتاج لأسباب تتعلق بالموثوقية والقدرة على التحمل.

**س: كم وقت فترة التبريد الافتراضية؟**

ج: 1 ساعة (3600 ثانية). يمكن تخصيصها:
```python
key_mgr = GeminiKeyManager(cooldown_duration=1800)  # 30 دقائق
```

**س: هل يمكن استخدام Gemini مع Ollama معاً؟**

ج: نعم، استخدم `fallback_to_ollama=True` للنسخ الاحتياطي.

---

## الدعم والمساعدة

للمزيد من المعلومات:
- وثائق Gemini: https://ai.google.dev/docs
- CyberGuard-AI README: `cyberguard-ai/README.md`
- تتبع المشاكل: راجع السجلات في `logs/`

---

**آخر تحديث:** فبراير 2026  
**الإصدار:** 1.0 (Production Ready)

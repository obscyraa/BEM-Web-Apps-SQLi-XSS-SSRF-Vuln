# 🔐 BEM Vulnerable Web Application (SQLi & Stored XSS Lab)

## 📌 Overview

This project is a deliberately vulnerable web application designed to demonstrate:

* SQL Injection (SQLi)
* Stored Cross-Site Scripting (XSS)
* Secure vs Vulnerable coding practices

It includes two modes:

* **VULNERABLE MODE** → exploits work
* **SECURE MODE** → mitigations applied

---

## ⚙️ Tech Stack

* Python (Flask)
* SQLite
* HTML/CSS

---

## 🚀 Installation & Setup

```bash
git clone https://github.com/ramveil/SQL-Injection-and-Stored-XSS-Vulnerabilities-in-BEM-Web-Apps.git
cd SQL-Injection-and-Stored-XSS-Vulnerabilities-in-BEM-Web-Apps

python -m venv venv
.\venv\Scripts\activate   # Windows

pip install -r requirements.txt
python app.py
```

Open in browser:

```
http://127.0.0.1:9999
```

---

## 🔁 Application Modes

* **VULNERABLE**

  * Raw SQL queries (SQLi possible)
  * Unsafe rendering (`|safe`) → XSS possible

* **SECURE**

  * Parameterized queries
  * Output escaping
  * Password hashing

---

## 💥 Vulnerabilities Demonstrated

### 1. SQL Injection (Login Bypass)

**Payload:**

```
' OR 1=1--
```

**Impact:**

* Authentication bypass
* Unauthorized admin access

📌 Root cause:
Unsafe string formatting in SQL query allows user input to modify query logic.

---

### 2. Stored XSS (Comments)

**Payload:**

```html
<script>alert('XSS')</script>
```

**Impact:**

* Script execution in victim browser
* Session hijacking potential

📌 Root cause:
User input rendered with `|safe` (no escaping).

---

## 🔄 Attack Flow

### SQL Injection Flow

1. User inputs payload in login form
2. Backend builds raw SQL query
3. Payload alters query logic
4. Authentication bypassed

---

### Stored XSS Flow

1. Attacker submits malicious script in comment
2. Server stores payload in database
3. Page renders comment using unsafe template
4. Victim loads page → script executes

---

## 🛡️ Mitigations

* Use parameterized queries
* Escape user input
* Avoid unsafe rendering (`|safe`)
* Implement proper authentication checks

---

## ⚠️ Disclaimer

This project is for educational purposes only.
Do NOT deploy in production.

---

## 👨‍💻 Authors

* Aldavi Azka Mahendra
* Setya Ramadan

# 💉 SQL Injection Security Assessment Report (`My Shop — Burp Suite & UNION SQLi`)

**Penetration Tester:** Rawan Semrin  
**Target Application:** *My Shop* Training Web Application (`http://127.0.0.1:5000` — `Python 3.11 / Flask / SQLite`)  
**Program:** NCSC — Masar Cybersecurity Training (Web Exploitation & SQL Injection)  
**Proxy & Testing Tooling:** `Burp Suite Community Edition v2026.2.4` | `Firefox + FoxyProxy`  
**Standards & Taxonomy:** `OWASP Top 10 (A03:2021 — Injection)` | `CWE-89 (SQL Injection)`  
**Classification:** `TLP:WHITE` — Educational & Offensive Security Portfolio Case Study  

---

## 1. Executive Summary & Environment Setup

A targeted security assessment was performed against the **My Shop** Flask web application following database initialization (`python init_db.py`) and local server deployment (`python app.py`). Testing confirmed **three (`3`) critical SQL Injection (`CWE-89`) vectors** across the authentication and product-filtering endpoints, allowing unauthenticated administrative login, disclosure of unreleased product records, and full extraction of cleartext user credentials—validated both via browser injection and real-time HTTP proxy manipulation in **Burp Suite**.

| Finding ID | SQLi Attack Vector | Vulnerable Parameter / Endpoint | Payload Executed | Security Impact |
| :---: | :--- | :--- | :--- | :--- |
| **`SQLI-01`** | **Authentication Bypass** | `username` (`POST /login`) | `administrator' -- ` | Full administrative session takeover without knowing password |
| **`SQLI-02`** | **Hidden Data Retrieval** | `category` (`GET /products`) | `Gifts' OR released=0 --` | Disclosure of unreleased/confidential product inventory |
| **`SQLI-03`** | **`UNION`-Based Credential Exfiltration** | `category` (`GET /products`) | `' UNION SELECT username \|\| ':' \|\| password FROM users --` | Complete extraction of `users` table (`administrator`, `wiener`) |

<p align="center">
  <img src="images/01-flask-db-environment-setup.png" alt="Database Initialization and Local Flask Server Setup" width="850" />
</p>

---

## 2. Step-by-Step Exploitation & Proof of Concept (`PoC`)

### 2.1 Authentication Bypass (`POST /login`)
* **Root Cause:** The login handler concatenates the user-supplied `username` directly into the SQL authentication query, allowing a single quote (`'`) and SQL comment sequence (`--`) to truncate the password verification clause.
* **Payload:** `administrator' -- `
* **Result:** Bypassed password validation and redirected immediately to `/dashboard` as `administrator`.

<p align="center">
  <img src="images/02-sqli-auth-bypass-login.png" alt="SQL Injection Authentication Bypass Payload in Login Form" width="850" />
</p>
<p align="center">
  <img src="images/03-auth-bypass-dashboard-access.png" alt="Authenticated Access to My Shop Admin Dashboard" width="850" />
</p>
---

### 2.2 Retrieving Hidden Unreleased Products (`GET /products?category=`)
* **Root Cause:** The product category filter appends unsanitized query string input into a `WHERE` clause filtering on `released=1`.
* **Payload:** `Gifts' OR released=0 --`
* **Result:** Overrode the release filter and exposed confidential unreleased items (*Drone*, *Prototype Watch*, *VR Headset*, *Unreleased Novel*).

<p align="center">
  <img src="images/04-sqli-hidden-unreleased-products.png" alt="SQL Injection Retrieving Hidden Unreleased Products" width="850" />
</p>

### 2.3 `UNION`-Based Credential Exfiltration (`users` Table)
* **Root Cause:** Unsanitized `SELECT` query output rendered directly into the HTML product list enabled `UNION SELECT` query stacking against the `users` table.
* **Payload:** `' UNION SELECT username || ':' || password FROM users --`
* **Extracted Credentials:**
  * `administrator:supersecret`
  * `wiener:bluecheese`

<p align="center">
  <img src="images/05-union-sqli-credential-dump.png" alt="UNION-Based SQL Injection Extracting User Credentials" width="850" />
</p>

---

## 3. Advanced Exploitation via `Burp Suite` Proxy Interception

To demonstrate protocol-level traffic manipulation independent of client-side browser controls:
1. Routed Firefox traffic through **Burp Suite Community Edition (`127.0.0.1:8080`)** via **FoxyProxy**.
2. Intercepted the raw `POST /login` HTTP request in **Proxy → Intercept** and injected `username=administrator' --&password=` directly into the URL-encoded request body.
3. Verified in **Proxy → HTTP History** that the backend returned **`HTTP 302 Found`** followed by an authenticated **`GET /dashboard`** session redirect.

<p align="center">
  <img src="images/06-burp-suite-request-intercept.png" alt="Burp Suite Proxy Intercepting and Modifying POST Login Request" width="850" />
</p>
<p align="center">
  <img src="images/07-burp-suite-http-history-302.png" alt="Burp Suite HTTP History Confirming 302 Redirect to Dashboard" width="850" />
</p>

---

## 4. Remediation & Secure Coding Recommendations

1. **Parameterized Queries (`Prepared Statements`):** Replace all string-formatted SQL statements with parameterized placeholders (`cursor.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))`) so user input is strictly treated as literal data, never executable SQL syntax.
2. **Cryptographic Password Hashing:** Store user passwords using adaptive one-way hashing (`bcrypt` or `Argon2id`) rather than cleartext strings (`supersecret`, `bluecheese`).
3. **Allowlist Input Validation & Least Privilege:** Validate `category` filter inputs against a strict server-side allowlist and bind the web application's database connection to a least-privilege database user.

# Login Security Audit

![Node.js](https://img.shields.io/badge/Node.js-339933?logo=node.js&logoColor=white)
![Express.js](https://img.shields.io/badge/Express.js-000000?logo=express&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Security_Audit-red)

**NV ProjectLab — Cybersecurity Interview Task**

## 1. Project Overview

This project demonstrates a practical security assessment of a web-based authentication system. Its primary objective is to identify common security vulnerabilities, evaluate their potential impact, and implement appropriate security countermeasures.

The project consists of two versions of the same login application:

- **Vulnerable Login System:** An intentionally insecure application designed for security analysis in a controlled laboratory environment.
- **Secure Login System:** An improved version implementing countermeasures against the identified vulnerabilities.

The project focuses on understanding the root causes of security vulnerabilities rather than simply exploiting them.

## 2. Technologies and Tools

| Technology | Purpose |
|---|---|
| Kali Linux | Security testing environment |
| Node.js | Backend runtime |
| Express.js | Web server and request handling |
| SQLite | Database management |
| HTML & CSS | User interface |
| Scrypt | Password hashing |
| Node.js Crypto | Cryptographic operations |
| Burp Suite Community | HTTP request and response analysis |
| Browser DevTools | Cookie and session inspection |
| Git & GitHub | Version control and documentation |

## 3. Project Architecture

The application uses two separate databases and operates in two independent security modes.

| Configuration | Vulnerable | Secure |
|---|---|---|
| Host | 127.0.0.1 | 127.0.0.1 |
| Port | 3000 | 3001 |
| Database | vulnerable.sqlite | secure.sqlite |
| Password storage | Plaintext | Scrypt |
| SQL queries | String concatenation | Parameterized queries |
| Rate limiting | Disabled | Enabled |
| Session tokens | Predictable | Cryptographically random |

Both application instances are restricted to the localhost interface.

## 4. Installation and Usage

### Prerequisites

- Node.js 22.13.0 or later
- npm
- Git
- SQLite
- Burp Suite Community Edition (optional)

### Clone the repository

```bash
git clone https://github.com/nyranrzz/login-security-audit.git
cd login-security-audit
```

### Install dependencies

```bash
npm install
```

### Start the vulnerable application

```bash
node server.js
```

Application URL: http://127.0.0.1:3000

### Start the secure application

Open a separate terminal and run:

```bash
node server.js --secure
```

Application URL: http://127.0.0.1:3001

The SQLite databases are automatically initialized when the applications start.

### Laboratory Credentials

| Field | Value |
|---|---|
| Username | alice |
| Password | LabOnly!2026 |

These credentials are intended exclusively for the local demonstration environment.

## 5. Security Vulnerability Assessment

| ID | Vulnerability | Estimated Risk |
|---|---|---|
| V-01 | SQL Injection | Critical* |
| V-02 | Plaintext Password Storage | High |
| V-03 | Missing Brute-Force Protection | High |
| V-04 | Reflected Cross-Site Scripting | Medium |
| V-05 | User Enumeration | Medium |
| V-06 | Insecure Session Management | High |

Risk levels represent qualitative laboratory assessments rather than formal CVSS scores.

*The Critical rating for SQL Injection represents its potential impact. Authentication bypass and database compromise have not been established by the basic input-handling test alone.*

## 6. Vulnerability Analysis and Remediation

### V-01 — SQL Injection (SQLi)

**CWE-89: Improper Neutralization of Special Elements Used in an SQL Command**

**Description**

SQL Injection occurs when untrusted user input is directly incorporated into SQL statements without appropriate parameterization.

The vulnerable application constructs database queries using user-controlled input, allowing that input to interfere with SQL syntax.

**Potential Impact**

- Unauthorized database access
- Exposure of sensitive information
- Authentication bypass in susceptible implementations
- Unauthorized data modification

**Remediation**

Prepared statements and parameterized queries prevent user input from being interpreted as executable SQL syntax.

**Secure Implementation**

```javascript
const user = db.prepare(
    'SELECT * FROM users WHERE username = ?'
).get(username);
```

This approach separates SQL instructions from user-supplied data.

### V-02 — Plaintext Password Storage

**CWE-256: Plaintext Storage of a Password**

**Risk Level: High**

**Description**

The vulnerable application stores passwords directly in the SQLite database without hashing.

If an unauthorized individual gains access to the database, stored credentials become immediately readable.

**Potential Impact**

- Credential exposure
- Account takeover
- Password reuse attacks
- Loss of user confidentiality

**Remediation**

The secure application uses Scrypt, a password-based key derivation function, combined with a randomly generated salt.

**Secure Implementation**

```javascript
const salt = crypto.randomBytes(16).toString('hex');

const hash = crypto.scryptSync(
    password,
    salt,
    64,
    {
        N: 32768,
        r: 8,
        p: 3,
        maxmem: 67108864
    }
).toString('hex');
```

Passwords are stored in the following format:

```text
salt:hash
```

A unique salt reduces the effectiveness of precomputed password attacks. Timing-safe comparison is used during password verification.

### V-03 — Missing Brute-Force Protection

**CWE-307: Improper Restriction of Excessive Authentication Attempts**

**Risk Level: High**

**Description**

The vulnerable application does not restrict repeated authentication attempts. This creates an opportunity for automated password guessing.

**Potential Impact**

- Unauthorized account access
- Credential stuffing
- Password guessing
- Increased server resource consumption

**Remediation**

The secure application implements account-based and IP-based rate limiting.

| Security Control | Configuration |
|---|---|
| Failed attempts per account | 5 |
| Failed attempts per IP address | 20 |
| Rate-limit window | 60 seconds |
| HTTP response | 429 Too Many Requests |
| Permanent account lockout | Disabled |

When the configured threshold is exceeded, further authentication attempts are temporarily restricted.

This reduces the effectiveness of automated password-guessing attempts.

### V-04 — Reflected Cross-Site Scripting (XSS)

**CWE-79: Improper Neutralization of Input During Web Page Generation**

**Risk Level: Medium**

**Description**

Cross-Site Scripting occurs when untrusted input is inserted into a web page without appropriate output encoding.

The vulnerable application reflects user-controlled content directly into its HTML response.

**Potential Impact**

- Unauthorized script execution
- Web page manipulation
- User impersonation
- Exposure of sensitive information

**Remediation**

The secure application applies HTML output encoding and implements a Content Security Policy.

**Secure Implementation**

```javascript
function escapeHTML(value) {
    return String(value)
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}
```

Additional security headers provide defense in depth:

- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Cache-Control

### V-05 — User Enumeration

**CWE-204: Observable Response Discrepancy**

**Risk Level: Medium**

**Description**

User Enumeration occurs when an authentication system returns distinguishable responses for valid and invalid usernames.

The vulnerable application returns different error messages depending on whether the submitted username exists.

**Potential Impact**

- Identification of registered accounts
- Targeted password-guessing attempts
- Social engineering
- Reduced effectiveness of account privacy controls

**Remediation**

The secure application returns a generic authentication error regardless of whether the username or password is incorrect.

**Secure Response**

```text
Invalid username or password
```

A dummy password hash is also verified for nonexistent accounts to reduce observable timing differences.

### V-06 — Insecure Session Management

**CWE-330: Use of Insufficiently Random Values**

**Risk Level: High**

**Description**

Authentication systems depend on secure session identifiers to maintain authenticated user states.

Predictable session identifiers and insufficient cookie protections may expose authenticated sessions to unauthorized access.

**Potential Impact**

- Session hijacking
- User impersonation
- Unauthorized access
- Compromise of authenticated sessions

**Remediation**

The secure application generates cryptographically random session identifiers.

**Secure Implementation**

```javascript
const token = crypto.randomBytes(32).toString('hex');
```

Session protection includes:

| Security Control | Implementation |
|---|---|
| Token entropy | 256 bits |
| HttpOnly | Enabled |
| SameSite | Lax |
| Session expiration | 30 minutes |
| Server-side validation | Enabled |
| Logout invalidation | Enabled |

The Secure cookie attribute is intentionally disabled in the local HTTP environment. It must be enabled when deploying over HTTPS.

## 7. Security Testing Methodology

The assessment compares the behavior of the vulnerable and secure application versions under identical test conditions.

Testing tools include Burp Suite Community Edition, Browser DevTools and the SQLite command-line interface.

The methodology consists of inspecting HTTP requests, analyzing authentication responses, reviewing database storage, examining session cookies, evaluating security controls and comparing application behavior before and after remediation.

## 8. Security Test Matrix

The following table describes the expected behavior based on the implemented security controls.

| Security Test | Vulnerable Version | Secure Version |
|---|---|---|
| SQL input handling | Unsafe query construction | Parameterized queries |
| Password storage | Readable plaintext | Salted Scrypt hash |
| Repeated login failures | No restriction | HTTP 429 |
| Untrusted HTML input | Interpreted as HTML | Encoded as text |
| Authentication errors | Distinguishable responses | Generic response |
| Session identifiers | Predictable | Cryptographically random |
| Session expiration | Not enforced | Enforced |
| HttpOnly cookie | Disabled | Enabled |

Actual manual test results should be documented alongside screenshots in the evidence directory.

## 9. Brute-Force Defense Strategy

### Scenario

An attacker attempts to authenticate against the same user account 1,000 times per minute.

### Proposed Solution

A single security mechanism is insufficient to provide reliable protection against high-volume authentication attacks. A layered defense strategy should be implemented.

**Account-Based Rate Limiting**

Restricts excessive failed authentication attempts targeting an individual account, including attempts originating from multiple IP addresses.

**IP-Based Rate Limiting**

Restricts excessive authentication attempts originating from the same IP address.

**Progressive Delays**

Gradually increases the waiting period between unsuccessful authentication attempts.

**Adaptive CAPTCHA**

Introduces an additional verification challenge only when suspicious behavior is detected, avoiding unnecessary friction for legitimate users.

**Multi-Factor Authentication (MFA)**

Provides an additional layer of protection even when a user's password has been compromised.

**Security Monitoring**

Records authentication failures and suspicious activity while avoiding the collection of plaintext passwords or session tokens.

**Distributed Rate Limiting**

In a production environment, a centralized storage mechanism such as Redis can maintain consistent authentication limits across multiple application instances.

### User Experience Considerations

Security controls should not unnecessarily prevent legitimate users from accessing their accounts.

Permanent account lockouts should be avoided because attackers could intentionally trigger them to create a denial-of-service condition against legitimate users.

The preferred approach combines temporary restrictions, progressive delays, adaptive verification and secure account recovery mechanisms.

The current laboratory implementation demonstrates account-based and IP-based rate limiting. CAPTCHA, MFA, progressive delays and distributed rate limiting are proposed production improvements.

## 10. Security Improvements Summary

| Security Control | Vulnerable | Secure |
|---|---|---|
| Parameterized SQL queries | No | Yes |
| Password hashing | No | Yes |
| Random password salts | No | Yes |
| Rate limiting | No | Yes |
| HTML output encoding | No | Yes |
| Content Security Policy | No | Yes |
| Generic authentication errors | No | Yes |
| Random session identifiers | No | Yes |
| HttpOnly cookies | No | Yes |
| Session expiration | No | Yes |

## 11. Limitations and Future Improvements

The secure application demonstrates fundamental authentication security principles but is not intended to be a complete production-ready authentication platform.

Future improvements include:

- HTTPS and TLS configuration
- Secure cookie enforcement
- Multi-factor authentication
- CSRF protection
- Redis-based session management
- Distributed rate limiting
- Adaptive CAPTCHA
- Structured security event logging
- Automated security regression testing
- Asynchronous password hashing and resource management

## 12. References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [MITRE Common Weakness Enumeration](https://cwe.mitre.org/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)

## 13. Conclusion

This project demonstrates how insecure programming practices can introduce significant vulnerabilities into web authentication systems.

The comparison between the vulnerable and improved implementations illustrates the importance of parameterized database queries, secure password storage, authentication rate limiting, output encoding and robust session management.

The main objective of this assessment is not exploitation, but understanding security weaknesses, evaluating their potential impact and implementing effective countermeasures.

Security should be integrated throughout the software development lifecycle rather than treated as an additional feature.

## 14. Ethical and Legal Disclaimer

This project was developed exclusively for educational purposes and as part of the NV ProjectLab Cybersecurity Interview Task.

The intentionally vulnerable application must only be operated in an authorized, isolated laboratory environment. It must not be deployed to publicly accessible infrastructure.

Unauthorized security testing against third-party systems is strictly prohibited.

## Author

**Nuran**

Information Security | Cybersecurity

GitHub: [@nyranrzz](https://github.com/nyranrzz)

---

*Identify vulnerabilities. Understand the risks. Implement effective defenses.*

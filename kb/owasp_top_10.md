# OWASP Top 10 Vulnerabilities & Mitigation Playbook

## 1. Broken Access Control
**Description:** Restrictions on what authenticated users are allowed to do are often not properly enforced. Attackers can exploit these flaws to access unauthorized functionality and/or data.
**Mitigation:** 
- Implement role-based access control (RBAC).
- Deny by default.
- Log access control failures and alert admins.

## 2. Cryptographic Failures
**Description:** Sensitive data, such as passwords, healthcare records, or credit cards, must be encrypted in transit and at rest.
**Mitigation:**
- Enforce TLS 1.2 or higher for all traffic.
- Never store passwords in plain text; use strong hashing algorithms like Argon2 or bcrypt.

## 3. Injection (SQL, NoSQL, OS Command)
**Description:** Attackers supply hostile data to an interpreter, forcing it to execute unintended commands or access unauthorized data.
**Mitigation:**
- Use parameterized queries (Prepared Statements).
- Implement strict input validation (allow-listing).
- Limit the permissions of the database user.

## 4. Insecure Design
**Description:** Missing or ineffective control design. Focuses on pre-coding activities like threat modeling and secure design patterns.
**Mitigation:**
- Adopt secure design principles.
- Use threat modeling for critical authentication, access control, and business logic.

## 5. Security Misconfiguration
**Description:** Insecure default settings, incomplete configurations, open cloud storage, or verbose error messages.
**Mitigation:**
- Implement a hardened build process.
- Remove unused features, frameworks, and services.
- Automate configuration verification.

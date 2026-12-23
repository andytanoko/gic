@workspace Act as a Senior Application Security Engineer. Perform a thorough security audit of this Python codebase and evaluate whether it is production-ready from a security standpoint.

Analyze the code specifically for:
1. **Injection & Execution Risks:** SQL/NoSQL injection, OS command injection (`subprocess`, `os.system`), Server-Side Template Injection (SSTI), and unsafe deserialization (`pickle`, `yaml.load`).
2. **Authentication & Authorization:** Broken access control, IDOR (Insecure Direct Object References), weak session management, improper OAuth/JWT handling, and missing route decorators/guards.
3. **Data & Secret Exposure:** Hardcoded API keys/secrets, sensitive data leaked in logs or error stack traces, and weak cryptography or hashing algorithms.
4. **Input Validation & File Handling:** Path traversal (`../`), unrestricted file uploads, SSRF (Server-Side Request Forgery), and missing rate limiting or payload size checks.
5. **Configuration & Dependencies:** Insecure defaults (e.g., `debug=True`, overly permissive CORS, missing CSRF protection, insecure cookies) and risky third-party libraries.

For every vulnerability or weakness found, provide:
- **Severity:** Critical, High, Medium, or Low
- **Location:** Exact file name and line numbers
- **Attack Scenario:** A brief explanation of how an attacker could exploit it
- **Remediation:** Concrete, secure Python code snippets to fix the issue

Conclude with an overall security posture summary and a prioritized checklist of fixes required before deployment.

"""Knowledge base builder — populate the RAG system with CWE/CVE data."""

import json
import logging
from pathlib import Path

from codesage.knowledge.rag import HybridRetriever

logger = logging.getLogger(__name__)

# Core CWE security weaknesses with descriptions and mitigations
CWE_KNOWLEDGE = [
    {
        "cwe_id": "CWE-89",
        "name": "SQL Injection",
        "description": "软件使用来自上游组件的外部输入构建全部或部分SQL命令，但未正确中和可能修改预期SQL命令的特殊元素。",
        "common_languages": ["Python", "Java", "PHP", "C#", "JavaScript"],
        "severity": "Critical",
        "mitigation": "Use parameterized queries (prepared statements). Never concatenate user input into SQL strings. Use ORM frameworks with built-in protections. Apply input validation and sanitization.",
        "code_example_vuln": "query = \"SELECT * FROM users WHERE name = '\" + username + \"'\"",
        "code_example_fix": "query = \"SELECT * FROM users WHERE name = ?\"\ncursor.execute(query, (username,))",
        "cwe_url": "https://cwe.mitre.org/data/definitions/89.html",
    },
    {
        "cwe_id": "CWE-79",
        "name": "Cross-Site Scripting (XSS)",
        "description": "软件未正确中和用户可控输入，导致输入被放置在输出中并作为网页提供给其他用户。",
        "common_languages": ["JavaScript", "TypeScript", "Python", "PHP", "Java"],
        "severity": "High",
        "mitigation": "HTML-encode all user-supplied data before rendering. Use Content Security Policy (CSP) headers. Validate and sanitize input. Use frameworks with auto-escaping (React, Vue, Angular). Set HttpOnly cookies.",
        "code_example_vuln": "element.innerHTML = userInput;",
        "code_example_fix": "element.textContent = userInput;\n// or use DOMPurify:\nelement.innerHTML = DOMPurify.sanitize(userInput);",
        "cwe_url": "https://cwe.mitre.org/data/definitions/79.html",
    },
    {
        "cwe_id": "CWE-120",
        "name": "Buffer Copy without Checking Size of Input (Classic Buffer Overflow)",
        "description": "程序将输入缓冲区复制到输出缓冲区，但未验证输入的大小是否小于输出缓冲区的大小，导致数据超出缓冲区边界。",
        "common_languages": ["C", "C++"],
        "severity": "Critical",
        "mitigation": "Use safe string functions: strncpy instead of strcpy, snprintf instead of sprintf. Use C++ std::string instead of char arrays. Enable stack canaries, ASLR, and DEP. Perform bounds checking before copy operations.",
        "code_example_vuln": "char buf[64];\nstrcpy(buf, user_input);",
        "code_example_fix": "char buf[64];\nstrncpy(buf, user_input, sizeof(buf) - 1);\nbuf[sizeof(buf) - 1] = '\\0';",
        "cwe_url": "https://cwe.mitre.org/data/definitions/120.html",
    },
    {
        "cwe_id": "CWE-416",
        "name": "Use After Free",
        "description": "引用已释放的内存可能导致程序崩溃、产生意外值或执行恶意代码。",
        "common_languages": ["C", "C++"],
        "severity": "Critical",
        "mitigation": "Set pointers to NULL after freeing. Use smart pointers (std::unique_ptr, std::shared_ptr) in C++. Use memory-safe languages where possible. Implement reference counting or garbage collection.",
        "code_example_vuln": "free(ptr);\nptr->data = value;",
        "code_example_fix": "free(ptr);\nptr = NULL;",
        "cwe_url": "https://cwe.mitre.org/data/definitions/416.html",
    },
    {
        "cwe_id": "CWE-22",
        "name": "Path Traversal",
        "description": "软件使用外部输入构建路径名，但未正确中和可解析到受限目录外位置的特殊元素（如\"../\"）。",
        "common_languages": ["Python", "Java", "PHP", "JavaScript", "Go"],
        "severity": "High",
        "mitigation": "Validate and sanitize file paths. Use a whitelist of allowed files. Normalize paths and verify they stay within allowed directory. Use chroot jails or container sandboxes.",
        "code_example_vuln": "file = open(\"/var/www/uploads/\" + filename, \"r\")",
        "code_example_fix": "import os\nsafe_path = os.path.normpath(os.path.join(\"/var/www/uploads/\", filename))\nif not safe_path.startswith(\"/var/www/uploads/\"):\n    raise ValueError(\"Invalid path\")\nfile = open(safe_path, \"r\")",
        "cwe_url": "https://cwe.mitre.org/data/definitions/22.html",
    },
    {
        "cwe_id": "CWE-78",
        "name": "OS Command Injection",
        "description": "软件使用外部输入构建全部或部分操作系统命令，但未正确中和可能修改预期命令的特殊元素。",
        "common_languages": ["Python", "PHP", "Java", "JavaScript", "Go", "Ruby"],
        "severity": "Critical",
        "mitigation": "Avoid calling OS commands with user input. Use library APIs instead of shell commands. If unavoidable, use array forms (subprocess.run with list, not shell=True). Strictly validate and sanitize input.",
        "code_example_vuln": "os.system(\"ping \" + user_host)",
        "code_example_fix": "import subprocess\nsubprocess.run([\"ping\", user_host], timeout=5, shell=False)",
        "cwe_url": "https://cwe.mitre.org/data/definitions/78.html",
    },
    {
        "cwe_id": "CWE-287",
        "name": "Improper Authentication",
        "description": "当攻击者声称具有某个身份时，软件未能充分证明该声明的正确性。",
        "common_languages": ["All"],
        "severity": "Critical",
        "mitigation": "Use established authentication frameworks (OAuth 2.0, OpenID Connect). Implement multi-factor authentication. Never hardcode credentials. Use secure password hashing (bcrypt, argon2). Implement account lockout and rate limiting.",
        "code_example_vuln": "if password == stored_password:\n    grant_access()",
        "code_example_fix": "import bcrypt\nif bcrypt.checkpw(password.encode(), stored_hash):\n    grant_access()",
        "cwe_url": "https://cwe.mitre.org/data/definitions/287.html",
    },
    {
        "cwe_id": "CWE-862",
        "name": "Missing Authorization",
        "description": "软件在用户尝试访问资源或执行操作时未执行授权检查。",
        "common_languages": ["All"],
        "severity": "High",
        "mitigation": "Implement authorization checks on every protected endpoint. Use role-based access control (RBAC). Apply the principle of least privilege. Verify permissions server-side (never client-side only).",
        "code_example_vuln": "@app.route('/admin')\ndef admin():\n    return render_admin_panel()",
        "code_example_fix": "@app.route('/admin')\n@require_role('admin')\ndef admin():\n    return render_admin_panel()",
        "cwe_url": "https://cwe.mitre.org/data/definitions/862.html",
    },
    {
        "cwe_id": "CWE-200",
        "name": "Exposure of Sensitive Information",
        "description": "软件向未获得明确授权的用户暴露了敏感信息。",
        "common_languages": ["All"],
        "severity": "Medium",
        "mitigation": "Never log sensitive data (passwords, tokens, PII). Use proper error handling that doesn't leak internals. Encrypt sensitive data at rest and in transit. Implement proper access controls for API responses.",
        "code_example_vuln": "print(f\"User {username} password: {password}\")",
        "code_example_fix": "logger.info(\"User %s logged in\", username)  # never log password",
        "cwe_url": "https://cwe.mitre.org/data/definitions/200.html",
    },
    {
        "cwe_id": "CWE-502",
        "name": "Deserialization of Untrusted Data",
        "description": "应用程序反序列化不受信任的数据，但未充分验证反序列化结果的有效性。",
        "common_languages": ["Python", "Java", "PHP", "C#", "JavaScript"],
        "severity": "Critical",
        "mitigation": "Avoid deserializing untrusted data. Use safe serialization formats (JSON). Use type-safe deserialization. Validate deserialized objects before use. Implement integrity checking.",
        "code_example_vuln": "data = pickle.loads(user_input)",
        "code_example_fix": "import json\ndata = json.loads(user_input)",
        "cwe_url": "https://cwe.mitre.org/data/definitions/502.html",
    },
    {
        "cwe_id": "CWE-798",
        "name": "Use of Hard-coded Credentials",
        "description": "软件包含硬编码的凭证，如密码或加密密钥，用于入站或出站通信。",
        "common_languages": ["All"],
        "severity": "Critical",
        "mitigation": "Store credentials in environment variables or secure vaults (HashiCorp Vault, AWS Secrets Manager). Use configuration files outside the repository. Implement secrets rotation. Never commit credentials to version control.",
        "code_example_vuln": "API_KEY = \"sk-abc123def456\"",
        "code_example_fix": "import os\nAPI_KEY = os.environ.get(\"API_KEY\")",
        "cwe_url": "https://cwe.mitre.org/data/definitions/798.html",
    },
    {
        "cwe_id": "CWE-918",
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "Web服务器从上游组件接收URL或类似请求并获取该URL的内容，但未充分确保请求被发送到预期的合法目标。",
        "common_languages": ["Python", "Java", "PHP", "JavaScript", "Go"],
        "severity": "High",
        "mitigation": "Validate and sanitize URLs. Use allowlists for permitted domains. Block requests to internal IP ranges (10.x, 172.16.x, 192.168.x, 127.x). Disable HTTP redirects when fetching.",
        "code_example_vuln": "response = requests.get(user_url)",
        "code_example_fix": "from urllib.parse import urlparse\nhost = urlparse(user_url).hostname\nif host not in ALLOWED_HOSTS:\n    raise ValueError(\"Host not allowed\")\nresponse = requests.get(user_url, allow_redirects=False)",
        "cwe_url": "https://cwe.mitre.org/data/definitions/918.html",
    },
    {
        "cwe_id": "CWE-190",
        "name": "Integer Overflow or Wraparound",
        "description": "软件执行的计算可能产生整数溢出或回绕，并且该整数被用于分配或访问资源。",
        "common_languages": ["C", "C++", "Java", "Go"],
        "severity": "High",
        "mitigation": "Use checked arithmetic operations. Validate integer inputs are within safe bounds. Use larger integer types (size_t, uint64_t) for allocation sizes. Use safe integer libraries.",
        "code_example_vuln": "int size = user_input;\nchar *buf = malloc(size);",
        "code_example_fix": "if (user_input < 0 || user_input > MAX_SIZE) return ERROR;\nsize_t size = (size_t)user_input;\nchar *buf = malloc(size);",
        "cwe_url": "https://cwe.mitre.org/data/definitions/190.html",
    },
    {
        "cwe_id": "CWE-352",
        "name": "Cross-Site Request Forgery (CSRF)",
        "description": "Web应用未充分验证一个格式正确、有效且一致的请求是否真正由用户发起。",
        "common_languages": ["JavaScript", "Python", "PHP", "Java"],
        "severity": "High",
        "mitigation": "Use CSRF tokens in forms. Implement SameSite cookie attribute (Strict/Lax). Verify Origin/Referer headers. Use double-submit cookie pattern. Modern frameworks often include CSRF protection by default.",
        "code_example_vuln": "<form action=\"/transfer\" method=\"POST\">\n  <input name=\"amount\">\n</form>",
        "code_example_fix": "<form action=\"/transfer\" method=\"POST\">\n  <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token }}\">\n  <input name=\"amount\">\n</form>",
        "cwe_url": "https://cwe.mitre.org/data/definitions/352.html",
    },
    {
        "cwe_id": "CWE-787",
        "name": "Out-of-bounds Write",
        "description": "软件在预定缓冲区的末尾之后或开头之前写入数据，可能导致内存损坏。",
        "common_languages": ["C", "C++"],
        "severity": "Critical",
        "mitigation": "Always validate indices before array access. Use bounds-checked containers (std::vector::at). Enable AddressSanitizer (ASan) during testing. Use safe string functions.",
        "code_example_vuln": "int arr[10];\narr[i] = value;",
        "code_example_fix": "std::vector<int> arr(10);\narr.at(i) = value;  // throws on out-of-bounds",
        "cwe_url": "https://cwe.mitre.org/data/definitions/787.html",
    },
    {
        "cwe_id": "CWE-295",
        "name": "Improper Certificate Validation",
        "description": "软件未验证或错误地验证了SSL/TLS证书，可能导致中间人攻击。",
        "common_languages": ["Python", "Java", "Go", "JavaScript"],
        "severity": "High",
        "mitigation": "Always verify SSL/TLS certificates. Use the system certificate store. Never disable certificate verification in production. Implement certificate pinning for critical connections.",
        "code_example_vuln": "requests.get(url, verify=False)",
        "code_example_fix": "requests.get(url, verify=True)",
        "cwe_url": "https://cwe.mitre.org/data/definitions/295.html",
    },
    {
        "cwe_id": "CWE-94",
        "name": "Code Injection",
        "description": "软件使用外部输入构建全部或部分代码段，但未正确中和可能修改代码语法或行为的特殊元素。",
        "common_languages": ["Python", "JavaScript", "PHP", "Ruby"],
        "severity": "Critical",
        "mitigation": "Never use eval(), exec(), or similar functions with user input. Use safe alternatives (JSON.parse instead of eval). Implement strict input validation.",
        "code_example_vuln": "eval(\"result = \" + user_expression)",
        "code_example_fix": "import ast\n# Parse and validate the AST before evaluating\ntree = ast.parse(user_expression, mode='eval')\n# Only allow safe operations...",
        "cwe_url": "https://cwe.mitre.org/data/definitions/94.html",
    },
    {
        "cwe_id": "CWE-367",
        "name": "Time-of-check Time-of-use (TOCTOU) Race Condition",
        "description": "软件在使用资源之前检查资源的状态，但资源状态可能在检查和使用之间发生变化（检查与使用的时间差竞争）。",
        "common_languages": ["C", "C++", "Go", "Java", "Python"],
        "severity": "High",
        "mitigation": "Use atomic operations. Use file locks. Minimize the window between check and use. Use safe APIs that combine check and use (e.g., open(O_CREAT | O_EXCL)).",
        "code_example_vuln": "if os.path.exists(filepath):\n    with open(filepath, 'r') as f:\n        data = f.read()",
        "code_example_fix": "import fcntl\nwith open(filepath, 'r') as f:\n    fcntl.flock(f, fcntl.LOCK_EX)\n    data = f.read()",
        "cwe_url": "https://cwe.mitre.org/data/definitions/367.html",
    },
    {
        "cwe_id": "CWE-434",
        "name": "Unrestricted Upload of File with Dangerous Type",
        "description": "软件允许攻击者上传危险类型的文件，这些文件可在系统环境中被自动处理执行。",
        "common_languages": ["Python", "PHP", "Java", "JavaScript", "Go"],
        "severity": "Critical",
        "mitigation": "Validate file type by content (magic bytes), not extension. Store uploaded files outside web root. Use randomized filenames. Scan uploaded files for malware. Restrict file size and type whitelist.",
        "code_example_vuln": "file.save(\"/var/www/uploads/\" + filename)",
        "code_example_fix": "import magic, uuid\nmime = magic.from_buffer(file.read(2048), mime=True)\nif mime not in ALLOWED_TYPES:\n    raise ValueError(\"Invalid file type\")\nfile.seek(0)\next = ALLOWED_EXTENSIONS.get(mime, '.bin')\nsafename = str(uuid.uuid4()) + ext\nfile.save(os.path.join(UPLOAD_DIR, safename))",
        "cwe_url": "https://cwe.mitre.org/data/definitions/434.html",
    },
    {
        "cwe_id": "CWE-327",
        "name": "Use of a Broken or Risky Cryptographic Algorithm",
        "description": "使用了已破损或有风险的加密算法、协议或实现方式，不再被认为是安全的。",
        "common_languages": ["All"],
        "severity": "High",
        "mitigation": "Use AES-256-GCM for encryption, SHA-256 or SHA-3 for hashing, ECDSA/Ed25519 for signatures. Avoid MD5, SHA-1, DES, RC4. Use established cryptographic libraries. Keep algorithms up to date.",
        "code_example_vuln": "hash = hashlib.md5(password).hexdigest()",
        "code_example_fix": "import bcrypt\nhash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
        "cwe_url": "https://cwe.mitre.org/data/definitions/327.html",
    },
]

# OWASP Top 10 2021 knowledge
OWASP_TOP10 = [
    {"rank": "A01", "name": "Broken Access Control", "cwe_ids": ["CWE-862", "CWE-863", "CWE-639", "CWE-352"]},
    {"rank": "A02", "name": "Cryptographic Failures", "cwe_ids": ["CWE-327", "CWE-295", "CWE-311"]},
    {"rank": "A03", "name": "Injection", "cwe_ids": ["CWE-89", "CWE-78", "CWE-94", "CWE-79"]},
    {"rank": "A04", "name": "Insecure Design", "cwe_ids": ["CWE-209", "CWE-256", "CWE-501"]},
    {"rank": "A05", "name": "Security Misconfiguration", "cwe_ids": ["CWE-16", "CWE-200", "CWE-611"]},
    {"rank": "A06", "name": "Vulnerable and Outdated Components", "cwe_ids": ["CWE-1104"]},
    {"rank": "A07", "name": "Identification and Authentication Failures", "cwe_ids": ["CWE-287", "CWE-798", "CWE-306"]},
    {"rank": "A08", "name": "Software and Data Integrity Failures", "cwe_ids": ["CWE-502", "CWE-829"]},
    {"rank": "A09", "name": "Security Logging and Monitoring Failures", "cwe_ids": ["CWE-778", "CWE-779"]},
    {"rank": "A10", "name": "Server-Side Request Forgery (SSRF)", "cwe_ids": ["CWE-918"]},
]


def build_knowledge_base(persist_dir: str = None, force_rebuild: bool = False):
    """Build the security knowledge base from embedded CWE/CVE data.

    Call this once to populate the ChromaDB with security knowledge.
    """
    retriever = HybridRetriever(persist_dir=persist_dir)

    if retriever.count() > 0 and not force_rebuild:
        logger.info("Knowledge base already has %d documents. Skipping build.", retriever.count())
        return retriever

    documents = []
    metadatas = []
    ids = []

    idx = 0

    # Add CWE knowledge
    for cwe in CWE_KNOWLEDGE:
        doc_text = (
            f"VULNERABILITY: {cwe['cwe_id']} - {cwe['name']}\n"
            f"SEVERITY: {cwe['severity']}\n"
            f"DESCRIPTION: {cwe['description']}\n"
            f"COMMON LANGUAGES: {', '.join(cwe['common_languages'])}\n"
            f"MITIGATION: {cwe['mitigation']}\n"
            f"VULNERABLE CODE EXAMPLE:\n{cwe['code_example_vuln']}\n"
            f"FIXED CODE EXAMPLE:\n{cwe['code_example_fix']}\n"
            f"REFERENCE: {cwe['cwe_url']}"
        )
        documents.append(doc_text)
        metadatas.append({
            "type": "cwe",
            "cwe_id": cwe["cwe_id"],
            "name": cwe["name"],
            "severity": cwe["severity"],
            "languages": ", ".join(cwe["common_languages"]),
        })
        ids.append(f"cwe_{cwe['cwe_id'].replace('CWE-', '')}")
        idx += 1

    # Add OWASP Top 10 knowledge
    for owasp in OWASP_TOP10:
        related_cwes = []
        for cwe_id in owasp["cwe_ids"]:
            for cwe in CWE_KNOWLEDGE:
                if cwe["cwe_id"] == cwe_id:
                    related_cwes.append(f"{cwe['cwe_id']}: {cwe['name']}")

        doc_text = (
            f"OWASP TOP 10: {owasp['rank']} - {owasp['name']}\n"
            f"RELATED CWES:\n" + "\n".join(related_cwes)
        )
        documents.append(doc_text)
        metadatas.append({
            "type": "owasp",
            "rank": owasp["rank"],
            "name": owasp["name"],
        })
        ids.append(f"owasp_{owasp['rank']}")
        idx += 1

    retriever.add_documents(documents, metadatas, ids)
    logger.info("Built knowledge base with %d documents.", idx)
    return retriever

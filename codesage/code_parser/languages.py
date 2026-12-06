"""Language configuration utilities."""

# File extension to language mapping
EXT_TO_LANG = {
    ".py": "python", ".pyw": "python", ".pyx": "python",
    ".java": "java", ".kt": "java", ".scala": "java",
    ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".c++": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".php": "php", ".phtml": "php",
    ".rb": "ruby",
}

# Language-specific comment patterns
COMMENT_PATTERNS = {
    "python": (r"#.*", r'"""[\s\S]*?"""', r"'''[\s\S]*?'''"),
    "java": (r"//.*", r"/\*[\s\S]*?\*/"),
    "javascript": (r"//.*", r"/\*[\s\S]*?\*/"),
    "typescript": (r"//.*", r"/\*[\s\S]*?\*/"),
    "go": (r"//.*", r"/\*[\s\S]*?\*/"),
    "c": (r"//.*", r"/\*[\s\S]*?\*/"),
    "cpp": (r"//.*", r"/\*[\s\S]*?\*/"),
    "rust": (r"//.*", r"/\*[\s\S]*?\*/"),
    "php": (r"//.*", r"#.*", r"/\*[\s\S]*?\*/"),
    "ruby": (r"#.*", r"=begin[\s\S]*?=end"),
}

# Common security-relevant file patterns
SECURITY_FILES = [
    "auth", "login", "password", "token", "session",
    "crypto", "encrypt", "decrypt", "hash",
    "sql", "query", "database", "db",
    "config", "secret", "credential", "key",
    "admin", "permission", "role", "access",
    "upload", "download", "file",
    "api", "endpoint", "route", "controller",
    "security", "csrf", "xss", "cors", "oauth",
]

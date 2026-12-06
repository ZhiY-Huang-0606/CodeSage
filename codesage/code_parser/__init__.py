"""
Multi-granularity code understanding module.
Uses Tree-sitter for AST parsing across 10+ languages.
"""

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from tree_sitter import Language, Parser, Node


class SupportedLanguage(str, Enum):
    PYTHON = "python"
    JAVA = "java"
    C = "c"
    CPP = "cpp"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    GO = "go"
    RUST = "rust"
    PHP = "php"
    RUBY = "ruby"

    @classmethod
    def from_extension(cls, ext: str):
        mapping = {
            ".py": cls.PYTHON, ".java": cls.JAVA,
            ".c": cls.C, ".h": cls.C,
            ".cpp": cls.CPP, ".cc": cls.CPP, ".cxx": cls.CPP, ".hpp": cls.CPP,
            ".js": cls.JAVASCRIPT, ".jsx": cls.JAVASCRIPT,
            ".ts": cls.TYPESCRIPT, ".tsx": cls.TYPESCRIPT,
            ".go": cls.GO, ".rs": cls.RUST,
            ".php": cls.PHP, ".rb": cls.RUBY,
        }
        return mapping.get(ext.lower())


EXT_TO_LANG = {
    ".py": "python", ".java": "java", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go", ".rs": "rust", ".php": "php", ".rb": "ruby",
}


def detect_language(filepath: str) -> Optional[str]:
    ext = Path(filepath).suffix.lower()
    return EXT_TO_LANG.get(ext)


@dataclass
class FunctionInfo:
    name: str
    start_line: int
    end_line: int
    source_code: str
    parameters: list[str] = field(default_factory=list)
    return_type: Optional[str] = None
    calls: list[str] = field(default_factory=list)
    has_user_input: bool = False
    has_database_query: bool = False
    has_file_operation: bool = False
    has_network_call: bool = False


@dataclass
class FileAnalysis:
    filepath: str
    language: str
    functions: list[FunctionInfo] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    total_lines: int = 0
    ast_json: Optional[str] = None


class CodeParser:
    """Multi-language code parser based on Tree-sitter."""

    # Security-sensitive sink patterns per language
    SINK_PATTERNS = {
        "python": {
            "sql": ["execute", "executemany", "raw", "cursor("],
            "command": ["os.system", "subprocess.call", "subprocess.run", "subprocess.Popen",
                       "os.popen", "os.exec", "eval(", "exec("],
            "file": ["open(", "os.remove", "os.rmdir", "shutil.rmtree"],
            "network": ["socket.", "urllib.request", "requests.get", "requests.post",
                       "httpx.get", "httpx.post", "flask.request"],
            "crypto": ["hashlib.md5", "hashlib.sha1", "random.rand", "crypto("],
            "deserialize": ["pickle.load", "yaml.load(", "marshal.loads(", "json.loads("],
        },
        "java": {
            "sql": ["Statement.execute", "PreparedStatement(", "createQuery("],
            "command": ["Runtime.exec", "ProcessBuilder("],
            "file": ["FileInputStream(", "FileOutputStream(", "RandomAccessFile(", "Files.delete"],
            "network": ["Socket(", "ServerSocket(", "HttpURLConnection", "URL.openConnection"],
            "crypto": ["MessageDigest.getInstance(\"MD5", "Math.random()"],
            "deserialize": ["ObjectInputStream(", "readObject()"],
        },
        "javascript": {
            "sql": [".query(", ".execute("],
            "command": ["child_process.exec", "child_process.spawn", "eval("],
            "file": ["fs.readFile", "fs.writeFile", "fs.unlink"],
            "network": ["fetch(", "XMLHttpRequest", "axios.get", "axios.post"],
            "xss": ["innerHTML", "document.write(", "eval("],
            "deserialize": ["JSON.parse(", "vm.runInNewContext"],
        },
        "typescript": {
            "sql": [".query(", ".execute("],
            "command": ["child_process.exec", "child_process.spawn", "eval("],
            "file": ["fs.readFile", "fs.writeFile", "fs.unlink"],
            "network": ["fetch(", "XMLHttpRequest", "axios.get", "axios.post"],
            "xss": ["innerHTML", "document.write(", "eval("],
            "deserialize": ["JSON.parse(", "vm.runInNewContext"],
        },
        "go": {
            "sql": ["db.Query(", "db.Exec(", "sql.Open("],
            "command": ["exec.Command(", "os.StartProcess", "syscall.Exec"],
            "file": ["os.Open(", "os.Create(", "os.Remove(", "ioutil.ReadFile"],
            "network": ["net.Dial(", "net.Listen(", "http.Get(", "http.Post("],
            "crypto": ["math/rand", "crypto/md5", "crypto/des"],
        },
        "c": {
            "memory": ["malloc(", "realloc(", "free(", "strcpy(", "strcat(", "sprintf(",
                      "gets(", "scanf(", "memcpy(", "memmove("],
            "command": ["system(", "popen(", "execve("],
            "file": ["fopen(", "remove(", "unlink("],
        },
        "cpp": {
            "memory": ["malloc(", "realloc(", "free(", "new ", "delete ", "strcpy(", "gets(",
                      "memcpy(", "new[]", "delete[]"],
            "command": ["system(", "popen(", "execve("],
            "file": ["fopen(", "std::fstream", "std::ifstream"],
        },
    }

    def __init__(self):
        self._parsers: dict[str, Parser] = {}
        self._init_parsers()

    def _init_parsers(self):
        """Lazily initialize parsers. Tree-sitter grammars are bundled or built-in."""
        pass

    def _get_or_build_parser(self, language: str) -> Optional[Parser]:
        if language in self._parsers:
            return self._parsers[language]

        try:
            import tree_sitter_python
            import tree_sitter_java
            import tree_sitter_javascript

            lib_map = {
                "python": tree_sitter_python.language(),
                "java": tree_sitter_java.language(),
                "javascript": tree_sitter_javascript.language(),
                "typescript": None,  # need tree-sitter-typescript package
            }
            lang_fn = lib_map.get(language)
            if lang_fn is None:
                return None
            parser = Parser(Language(lang_fn))
            self._parsers[language] = parser
            return parser
        except ImportError:
            return None

    def parse_file(self, filepath: str) -> Optional[FileAnalysis]:
        """Parse a source file into structured analysis."""
        path = Path(filepath)
        if not path.exists():
            return None

        language = detect_language(filepath)
        if not language:
            return None

        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()

        return self.parse_source(source, language, str(path))

    def parse_source(self, source: str, language: str,
                     filepath: str = "<input>") -> FileAnalysis:
        """Parse source code string into structured analysis."""
        analysis = FileAnalysis(
            filepath=filepath,
            language=language,
            total_lines=len(source.splitlines()),
        )

        parser = self._get_or_build_parser(language)

        if parser is not None:
            # Use Tree-sitter for AST analysis
            tree = parser.parse(bytes(source, "utf-8"))
            analysis.ast_json = self._node_to_json(tree.root_node)
            analysis.functions = self._extract_functions_ts(tree.root_node, source, language)
            analysis.imports = self._extract_imports_ts(tree.root_node, source, language)
        else:
            # Fallback: Regex-based function extraction
            analysis.functions = self._extract_functions_regex(source, language)
            analysis.imports = self._extract_imports_regex(source, language)

        # Mark sink patterns
        self._mark_sinks(analysis, source)

        return analysis

    def _node_to_json(self, node: Node) -> str:
        """Convert AST node to JSON string for LLM consumption."""
        def walk(n):
            children = [walk(c) for c in n.children] if n.children else []
            node_info = {"type": n.type}
            if n.is_named:
                node_info["named"] = True
            if n.text:
                text = n.text.decode("utf-8", errors="replace")
                if len(text) < 100:
                    node_info["text"] = text
            if children:
                node_info["children"] = children
            return node_info

        return json.dumps(walk(node), ensure_ascii=False)

    def _extract_functions_ts(self, root: Node, source: str,
                              language: str) -> list[FunctionInfo]:
        """Extract functions using Tree-sitter AST."""
        functions = []
        func_types = {
            "python": ["function_definition"],
            "java": ["method_declaration", "constructor_declaration"],
            "javascript": ["function_declaration", "method_definition",
                          "arrow_function", "function_expression"],
            "typescript": ["function_declaration", "method_definition",
                          "arrow_function", "function_expression"],
            "go": ["function_declaration", "method_declaration"],
            "c": ["function_definition"],
            "cpp": ["function_definition"],
            "rust": ["function_item"],
        }

        target_types = func_types.get(language, ["function_definition"])

        def walk(node):
            if node.type in target_types:
                name_node = node.child_by_field_name("name")
                name = name_node.text.decode() if name_node else "anonymous"
                start = node.start_point[0] + 1
                end = node.end_point[0] + 1
                func_source = source[node.start_byte:node.end_byte]

                # Extract parameters
                params_node = node.child_by_field_name("parameters")
                params = []
                if params_node:
                    param_text = source[params_node.start_byte:params_node.end_byte]
                    params = [p.strip().split(":")[0].strip().lstrip("*")
                             for p in param_text.strip("()").split(",") if p.strip()]

                functions.append(FunctionInfo(
                    name=name, start_line=start, end_line=end,
                    source_code=func_source, parameters=params,
                ))
            for child in node.children:
                walk(child)

        walk(root)
        return functions

    def _extract_functions_regex(self, source: str, language: str) -> list[FunctionInfo]:
        """Regex-based function extraction fallback."""
        import re
        functions = []
        lines = source.splitlines()

        patterns = {
            "python": r'^\s*def\s+(\w+)\s*\(',
            "java": r'^\s*(?:public|private|protected|static|\s)+[\w<>\[\]]+\s+(\w+)\s*\(',
            "javascript": r'(?:function\s+(\w+)|(\w+)\s*=\s*(?:function|\([^)]*\)\s*=>))',
            "go": r'^\s*func\s+(?:\(\w+\s+\*?\w+\)\s+)?(\w+)\s*\(',
            "c": r'^\s*[\w\[\]*]+\s+(\w+)\s*\([^)]*\)\s*\{',
            "cpp": r'^\s*[\w\[\]*:]+\s+(\w+)\s*\([^)]*\)\s*(?:const\s*)?\{',
            "rust": r'^\s*(?:pub\s+)?fn\s+(\w+)\s*\(',
            "php": r'(?:function\s+(\w+)|(\w+)\s*=\s*function)',
        }

        pattern = patterns.get(language, patterns["c"])
        func_lines = []

        for i, line in enumerate(lines):
            m = re.search(pattern, line)
            if m:
                name = next(g for g in m.groups() if g is not None)
                func_lines.append((i + 1, name))

        for i, (start, name) in enumerate(func_lines):
            end = func_lines[i + 1][0] - 1 if i + 1 < len(func_lines) else len(lines)
            func_source = "\n".join(lines[start - 1:end])
            functions.append(FunctionInfo(
                name=name, start_line=start, end_line=end,
                source_code=func_source,
            ))

        return functions

    def _extract_imports_ts(self, root: Node, source: str,
                            language: str) -> list[str]:
        """Extract import statements using Tree-sitter."""
        imports = []
        import_types = {
            "python": ["import_statement", "import_from_statement"],
            "java": ["import_declaration"],
            "javascript": ["import_statement"],
            "typescript": ["import_statement"],
            "go": ["import_declaration"],
            "rust": ["use_declaration"],
        }
        target = import_types.get(language, ["import_declaration"])

        def walk(node):
            if node.type in target:
                imports.append(source[node.start_byte:node.end_byte].strip())
            for child in node.children:
                walk(child)

        walk(root)
        return imports

    def _extract_imports_regex(self, source: str, language: str) -> list[str]:
        """Regex-based import extraction fallback."""
        import re
        patterns = {
            "python": r'^(?:import\s+|from\s+\w+)',
            "java": r'^import\s+',
            "javascript": r'^(?:import\s+|require\()',
            "go": r'"github\.com|"golang\.org|"[^"]*"',
            "c": r'^#include\s+',
            "cpp": r'^#include\s+',
            "rust": r'^use\s+',
        }
        pattern = patterns.get(language)
        if not pattern:
            return []
        return [l.strip() for l in source.splitlines()
                if re.search(pattern, l)]

    def _mark_sinks(self, analysis: FileAnalysis, source: str):
        """Mark functions that call security-sensitive sinks."""
        patterns = self.SINK_PATTERNS.get(analysis.language, {})
        source_lower = source.lower()

        for func in analysis.functions:
            func_lower = func.source_code.lower()
            for category, sinks in patterns.items():
                for sink in sinks:
                    if sink.lower() in func_lower:
                        if category == "sql":
                            func.has_database_query = True
                        elif category == "file":
                            func.has_file_operation = True
                        elif category == "network":
                            func.has_network_call = True

            func.has_user_input = any(
                kw in func_lower for kw in
                ["input(", "request.", "getparam", "getarg", "argv", "stdin",
                 "req.body", "req.query", "req.params", "scanner.next",
                 "bufferedreader", "console.readline", "scanf"]
            )

    def get_code_chunks(self, filepath: str,
                        chunk_size: int = 512) -> list[dict]:
        """Split file into LLM-friendly chunks with overlap."""
        analysis = self.parse_file(filepath)
        if not analysis:
            return []

        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

        chunks = []
        current_chunk = []
        current_tokens = 0

        for i, line in enumerate(lines):
            line_tokens = len(line.split())
            if current_tokens + line_tokens > chunk_size and current_chunk:
                chunks.append({
                    "start_line": i - len(current_chunk) + 1,
                    "end_line": i,
                    "content": "".join(current_chunk),
                    "language": analysis.language,
                    "filepath": filepath,
                })
                # 64-token overlap
                overlap_tokens = 0
                current_chunk = []
                for overlap_line in reversed(current_chunk[-6:]):
                    tok = len(overlap_line.split())
                    if overlap_tokens + tok > 64:
                        break
                    current_chunk.insert(0, overlap_line)
                    overlap_tokens += tok
                current_tokens = overlap_tokens

            current_chunk.append(line)
            current_tokens += line_tokens

        if current_chunk:
            chunks.append({
                "start_line": len(lines) - len(current_chunk) + 1,
                "end_line": len(lines),
                "content": "".join(current_chunk),
                "language": analysis.language,
                "filepath": filepath,
            })

        return chunks


# Singleton
_parser_instance: Optional[CodeParser] = None


def get_parser() -> CodeParser:
    global _parser_instance
    if _parser_instance is None:
        _parser_instance = CodeParser()
    return _parser_instance

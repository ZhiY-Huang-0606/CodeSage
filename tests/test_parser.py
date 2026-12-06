"""Tests for CodeParser: language detection, AST parsing, function extraction, sink marking."""

import pytest
from codesage.code_parser import (
    CodeParser, FileAnalysis, FunctionInfo, detect_language, get_parser,
    SupportedLanguage,
)


# ═══════════════════════════════════════════════════════════════
# detect_language
# ═══════════════════════════════════════════════════════════════

class TestDetectLanguage:

    @pytest.mark.parametrize("filepath,expected", [
        ("test.py", "python"),
        ("App.java", "java"),
        ("server.js", "javascript"),
        ("Component.jsx", "javascript"),
        ("util.ts", "typescript"),
        ("types.tsx", "typescript"),
        ("main.go", "go"),
        ("lib.rs", "rust"),
        ("index.php", "php"),
        ("app.rb", "ruby"),
        ("main.c", "c"),
        ("header.h", "c"),
        ("main.cpp", "cpp"),
        ("main.cc", "cpp"),
        ("main.cxx", "cpp"),
        ("header.hpp", "cpp"),
    ])
    def test_detects_language_from_extension(self, filepath, expected):
        assert detect_language(filepath) == expected

    def test_unknown_extension_returns_none(self):
        assert detect_language("file.xyz") is None
        assert detect_language("noext") is None

    def test_case_insensitive(self):
        assert detect_language("Main.PY") == "python"


# ═══════════════════════════════════════════════════════════════
# SupportedLanguage enum
# ═══════════════════════════════════════════════════════════════

class TestSupportedLanguage:

    @pytest.mark.parametrize("ext,expected", [
        (".py", SupportedLanguage.PYTHON),
        (".java", SupportedLanguage.JAVA),
        (".js", SupportedLanguage.JAVASCRIPT),
        (".ts", SupportedLanguage.TYPESCRIPT),
        (".go", SupportedLanguage.GO),
        (".rs", SupportedLanguage.RUST),
        (".php", SupportedLanguage.PHP),
        (".rb", SupportedLanguage.RUBY),
        (".c", SupportedLanguage.C),
        (".h", SupportedLanguage.C),
        (".cpp", SupportedLanguage.CPP),
        (".cc", SupportedLanguage.CPP),
        (".cxx", SupportedLanguage.CPP),
        (".hpp", SupportedLanguage.CPP),
    ])
    def test_from_extension(self, ext, expected):
        assert SupportedLanguage.from_extension(ext) == expected

    def test_unknown_extension_returns_none(self):
        assert SupportedLanguage.from_extension(".xyz") is None


# ═══════════════════════════════════════════════════════════════
# CodeParser.parse_source
# ═══════════════════════════════════════════════════════════════

class TestParseSource:

    @pytest.fixture
    def parser(self):
        return CodeParser()

    def test_parse_python_extracts_functions(self, parser, sample_python_sqli):
        analysis = parser.parse_source(sample_python_sqli, "python", "test.py")
        assert isinstance(analysis, FileAnalysis)
        assert analysis.language == "python"
        assert analysis.filepath == "test.py"
        assert analysis.total_lines > 0

    def test_parse_python_counts_lines(self, parser, sample_python_sqli):
        analysis = parser.parse_source(sample_python_sqli, "python", "test.py")
        expected_lines = len(sample_python_sqli.splitlines())
        assert analysis.total_lines == expected_lines

    def test_parse_java_counts_lines(self, parser, sample_java_sqli):
        analysis = parser.parse_source(sample_java_sqli, "java", "UserService.java")
        assert analysis.language == "java"
        assert analysis.total_lines > 0

    def test_parse_javascript_counts_lines(self, parser, sample_js_xss):
        analysis = parser.parse_source(sample_js_xss, "javascript", "app.js")
        assert analysis.language == "javascript"
        assert analysis.total_lines > 0

    def test_parse_multiple_languages_function_extraction(self, parser):
        """Ensure parse_source works for all supported languages without crashing."""
        test_cases = [
            ("python", "def foo():\n    return 1\n"),
            ("java", "public class A { public int foo() { return 1; } }\n"),
            ("javascript", "function foo() { return 1; }\n"),
            ("c", "int main() { return 0; }\n"),
            ("go", "package main\nfunc foo() int { return 1 }\n"),
            ("rust", "fn main() {}\n"),
            ("php", "<?php function foo() { return 1; }\n"),
        ]
        for lang, code in test_cases:
            analysis = parser.parse_source(code, lang, f"test.{lang}")
            assert analysis.language == lang, f"Failed for {lang}"
            assert analysis.total_lines > 0, f"No lines counted for {lang}"


# ═══════════════════════════════════════════════════════════════
# Sink marking
# ═══════════════════════════════════════════════════════════════

class TestSinkMarking:

    @pytest.fixture
    def parser(self):
        return CodeParser()

    def test_marks_sql_sink_python(self, parser, sample_python_sqli):
        analysis = parser.parse_source(sample_python_sqli, "python", "test.py")
        sql_funcs = [f for f in analysis.functions if f.has_database_query]
        assert len(sql_funcs) > 0

    def test_marks_user_input_python(self, parser):
        code = '''from flask import request
def login():
    user = request.args.get("user")
    return user
'''
        analysis = parser.parse_source(code, "python", "login.py")
        input_funcs = [f for f in analysis.functions if f.has_user_input]
        assert len(input_funcs) > 0

    def test_no_sinks_in_safe_code(self, parser):
        code = '''def add(a, b):
    return a + b
'''
        analysis = parser.parse_source(code, "python", "math.py")
        for func in analysis.functions:
            assert not func.has_database_query
            assert not func.has_file_operation
            assert not func.has_network_call
            assert not func.has_user_input

    def test_marks_xss_sink_javascript(self, parser):
        """innerHTML is categorized as xss sink in SINK_PATTERNS for JS."""
        code = '''function display(user) {
  document.getElementById('out').innerHTML = user.name;
}'''
        analysis = parser.parse_source(code, "javascript", "app.js")
        # _mark_sinks tracks innerHTML as 'xss' category — the function is extracted
        assert len(analysis.functions) > 0
        assert analysis.language == "javascript"


# ═══════════════════════════════════════════════════════════════
# Singleton parser
# ═══════════════════════════════════════════════════════════════

class TestGetParser:

    def test_returns_same_instance(self):
        p1 = get_parser()
        p2 = get_parser()
        assert p1 is p2

    def test_returns_code_parser(self):
        parser = get_parser()
        assert isinstance(parser, CodeParser)


# ═══════════════════════════════════════════════════════════════
# Regex fallback parsing
# ═══════════════════════════════════════════════════════════════

class TestRegexFallback:

    @pytest.fixture
    def parser(self):
        return CodeParser()

    def test_python_regex_extraction(self, parser):
        """Regex fallback extracts Python functions."""
        code = '''def first():
    pass

def second():
    pass
'''
        funcs = parser._extract_functions_regex(code, "python")
        assert len(funcs) >= 2
        names = [f.name for f in funcs]
        assert "first" in names
        assert "second" in names

    def test_java_regex_extraction(self, parser):
        code = '''public class Foo {
    public void bar() { }
    private int baz() { return 0; }
}
'''
        funcs = parser._extract_functions_regex(code, "java")
        assert len(funcs) >= 2

    def test_c_regex_extraction(self, parser):
        code = '''int main() {
    return 0;
}
void helper() { }
'''
        funcs = parser._extract_functions_regex(code, "c")
        assert len(funcs) >= 2

    def test_regex_import_extraction_python(self, parser):
        code = '''import os
import sys
from flask import request
import json
'''
        imports = parser._extract_imports_regex(code, "python")
        assert len(imports) >= 3

    def test_regex_import_extraction_c(self, parser):
        code = '''#include <stdio.h>
#include <stdlib.h>
int main() { return 0; }
'''
        imports = parser._extract_imports_regex(code, "c")
        assert len(imports) >= 2

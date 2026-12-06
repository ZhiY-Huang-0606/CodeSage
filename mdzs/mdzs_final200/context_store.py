"""Read immutable Git snapshots; AST is for locating text, never classifying bugs.

No checkout, clone, fetch, compilation, commit message, patch, or label is sent
to the API. Context retrieval is bounded and cannot prove complete call coverage.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
from posixpath import normpath, dirname, join
import re
import subprocess

SCHEMA = "mdzs-git-context-v3"
READY = {"ready", "ready_consensus"}
SUFFIXES = ("*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.hxx")
HEX = re.compile(r"[0-9a-fA-F]{7,64}\Z")
SYMBOL = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}\Z")


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def git(repo, *args, allow_no_match=False, input_data=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH="1")
    result = subprocess.run(["git", "--no-pager", "-c", "protocol.allow=never", "-c",
        "core.fsmonitor=false", "-C", str(repo), *args], input=input_data,
        capture_output=True, env=env, timeout=45)
    if result.returncode and not (allow_no_match and result.returncode == 1):
        raise ValueError("Git snapshot unavailable: " + result.stderr.decode("utf-8", "replace")[:350])
    return result.stdout


@lru_cache(maxsize=2)
def parser_for(language):
    from tree_sitter import Language, Parser
    if language == "cpp":
        import tree_sitter_cpp as grammar
    else:
        import tree_sitter_c as grammar
    return Parser(Language(grammar.language()))


def lang(value):
    if str(value).lower() in {"c", "c/c++"}:
        return "c"
    if str(value).lower() in {"cpp", "c++"}:
        return "cpp"
    return None


def walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def ast_tokens(node, data):
    """Whitespace/comments are excluded; literals and token kinds are preserved."""
    values, stack = [], [node]
    while stack:
        item = stack.pop()
        if item.type == "comment":
            continue
        if item.children:
            stack.extend(reversed(item.children))
        else:
            values.append((item.type, data[item.start_byte:item.end_byte].decode("utf-8")))
    return digest(canonical(values))


def text_of(node, data):
    return decode_text(data[node.start_byte:node.end_byte])[0] if node else ""


def decode_text(data):
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeError:
        # This is a reversible byte mapping, not a claim about the original encoding.
        return data.decode("latin-1"), "unverified_encoding_byte_mapping"


TOKEN = re.compile(rb'''\s+|/\*[\s\S]*?\*/|//[^\r\n]*|(?:u8|[LuU])?"(?:\\[\s\S]|[^"\\])*"|(?:u8|[LuU])?'(?:\\[\s\S]|[^'\\])*'|[A-Za-z_][A-Za-z_0-9]*|(?:[0-9]|\.[0-9])(?:[eEpP][+-]|[A-Za-z_0-9.])*|>>=|<<=|->\*|\.\.\.|##|::|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|[^\s]''')
RAW_STRING = re.compile(rb'(?:u8|[LuU])?R"([^\s()\\]{0,16})\(')


def lexical_tokens(data):
    """Token values and byte spans. Preserve literal contents, including C++ raw strings."""
    result, position, line_start, directive = [], 0, True, False
    while position < len(data):
        splice = re.match(rb'\\\r?\n', data[position:position + 3])
        if splice:
            # Keep conservative splice identity; joining identifiers/operators
            # across a splice must not compare equal to whitespace-separated tokens.
            result.append(('PP_SPLICE', position, position + splice.end()))
            position += splice.end()
            continue
        raw = RAW_STRING.match(data, position)
        if raw:
            close = b')' + raw.group(1) + b'"'
            end = data.find(close, raw.end())
            if end < 0:
                raise ValueError("Unclosed raw string in source")
            end += len(close)
            result.append((data[position:end].hex(), position, end))
            position = end
            line_start = False
            continue
        match = TOKEN.match(data, position)
        if not match:
            raise ValueError("Cannot tokenize source")
        value = match.group()
        if value.isspace():
            if b'\n' in value:
                if directive:
                    result.append(('PP_EOL', match.start(), match.start() + value.index(b'\n')))
                line_start, directive = True, False
        elif not value.startswith((b'//', b'/*')):
            if line_start and value == b'#':
                directive = True
            if (directive and value == b'(' and len(result) >= 3 and
                    result[-3][0] == b'#'.hex() and result[-2][0] == b'define'.hex() and
                    result[-1][2] == match.start()):
                result.append(('PP_FUNCTION_MACRO', match.start(), match.start()))
            result.append((value.hex(), match.start(), match.end()))
            line_start = False
        position = match.end()
    if directive:
        result.append(('PP_EOL', len(data), len(data)))
    return result


def token_digest(data):
    return digest(canonical([item[0] for item in lexical_tokens(data)]))


@lru_cache(maxsize=64)
def blob_tokens(repo, blob):
    return lexical_tokens(source_bytes(repo, blob))


def declared_name(node, data):
    item = node.child_by_field_name("declarator") or node.child_by_field_name("name")
    while item is not None:
        child = item.child_by_field_name("declarator") or item.child_by_field_name("name")
        if child is None:
            break
        item = child
    value = text_of(item, data)
    return value.split("::")[-1] if value else ""


def target_info(source, language):
    language = lang(language)
    if not language:
        raise ValueError("Repository context currently supports C/C++ functions")
    data = source.encode("utf-8")
    tree = parser_for(language).parse(data)
    functions = [n for n in walk(tree.root_node) if n.type == "function_definition"]
    tokens = lexical_tokens(data)
    # Normal declarations and macros around the function remain part of the matching
    # span. Nothing is preprocessed or expanded by executing code from the repository.
    if len(functions) > 1:
        raise ValueError("Target contains more than one function")
    name = declared_name(functions[0], data) if functions else ""
    opening_byte = next((t[1] for t in tokens if t[0] == b'{'.hex()), -1)
    opening = len(data[:opening_byte].decode('utf-8')) if opening_byte >= 0 else -1
    header = source[:opening] if opening >= 0 else ""
    macro_name = re.search(r'\b([A-Za-z_]\w*)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\(', header)
    if macro_name:
        name = macro_name.group(2)
    if not functions and not macro_name:
        raise ValueError("Target needs a full C/C++ function or a macro-named function")
    if not SYMBOL.fullmatch(name):
        raise ValueError("Cannot locate a simple target function symbol")
    if not tokens or opening < 0:
        raise ValueError("Missing full function body")
    return {"name": name, "ast_sha256": ast_tokens(functions[0], data) if functions else None,
            "language": language, "parser_has_error": tree.root_node.has_error,
            "token_count": len(tokens), "tokens_sha256": digest(canonical([t[0] for t in tokens])),
            "token_prefix": [t[0] for t in tokens[:8]], "token_suffix": [t[0] for t in tokens[-8:]],
            "locator": "exact_full_input_tokens"}


def grep_files(repo, revision, symbol):
    if not SYMBOL.fullmatch(symbol):
        raise ValueError("Invalid context symbol")
    result = git(repo, "grep", "-I", "-l", "-z", "-w", "-F", "-e", symbol,
                 revision, "--", *SUFFIXES, allow_no_match=True)
    prefix = revision + ":"
    paths = []
    for value in result.decode("utf-8").split("\0"):
        if value:
            if not value.startswith(prefix):
                raise ValueError("Unexpected Git grep output")
            paths.append(value[len(prefix):])
    return sorted(set(paths))


@lru_cache(maxsize=512)
def source_entry(repo, revision, path):
    # Only normal tracked source blobs; skip symlinks and gitlinks.
    entry = git(repo, "ls-tree", "-z", revision, "--", path).split(b"\0")[0]
    if not entry:
        raise ValueError("Missing source path in snapshot")
    metadata, found_path = entry.split(b"\t", 1)
    mode, kind, blob = metadata.decode().split()
    if mode not in {"100644", "100755"} or kind != "blob" or found_path.decode() != path:
        raise ValueError("Context path is not a regular tracked source file")
    return blob


@lru_cache(maxsize=128)
def source_bytes(repo, blob):
    if int(git(repo, "cat-file", "-s", blob).decode()) > 4 * 1024 * 1024:
        raise ValueError("Source file exceeds the 4 MiB context lookup limit")
    data = git(repo, "cat-file", "blob", blob)
    if b"\0" in data:
        raise ValueError("Binary source file")
    return data


@lru_cache(maxsize=64)
def source_tree(repo, revision, path, language):
    blob = source_entry(repo, revision, path)
    data = source_bytes(repo, blob)
    grammar = "cpp" if Path(path).suffix.lower() in {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"} else language
    return data, parser_for(grammar).parse(data), blob


def find_target(repo, revision, target, path_hint=None):
    paths = [path_hint] if path_hint else grep_files(repo, revision, target["name"])
    if len(paths) > 256:
        raise ValueError("Too many target symbol matches; supply an explicit path override")
    matches = []
    for path in paths:
        data, tree, blob = source_tree(str(repo), revision, path, target["language"])
        tokens = blob_tokens(str(repo), blob)
        values = [t[0] for t in tokens]
        size = target["token_count"]
        for start in range(len(tokens) - size + 1):
            if (values[start:start + len(target["token_prefix"])] != target["token_prefix"] or
                    values[start + size - len(target["token_suffix"]):start + size] != target["token_suffix"]):
                continue
            if digest(canonical(values[start:start + size])) == target["tokens_sha256"]:
                matches.append({"revision": revision, "path": path, "blob": blob,
                    "start_line": data.count(b'\n', 0, tokens[start][1]) + 1,
                    "end_line": data.count(b'\n', 0, tokens[start + size - 1][2]) + 1})
    return matches


def resolve_target(row, repo, override=None):
    base = {"source_sha256": digest(row["code"]), "project": row.get("project"),
            "dataset_commit": row.get("commit_id"), "repo": str(Path(repo).resolve()) if repo else None}
    if not repo or not Path(repo).is_dir():
        return dict(base, status="missing_repository")
    try:
        target = target_info(row["code"], row["language"])
        base["target"] = target
        commit = (override or {}).get("revision", row.get("commit_id", ""))
        if not isinstance(commit, str) or not HEX.fullmatch(commit):
            return dict(base, status="missing_or_invalid_commit")
        revision = git(repo, "rev-parse", "--verify", commit + "^{commit}").decode().strip()
        if override:
            candidates = [revision]
        else:
            # Read raw commit headers, not rev-list (which hides parents in shallow repos).
            headers = git(repo, "cat-file", "commit", revision).split(b"\n\n", 1)[0]
            parents = [line.split()[1].decode() for line in headers.splitlines() if line.startswith(b"parent ")]
            candidates = [revision] + parents
        matches = []
        for candidate in candidates:
            # Missing parents invalidate uniqueness; no fallback to whatever is available.
            git(repo, "cat-file", "-e", candidate + "^{commit}")
            matches.extend(find_target(repo, candidate, target, (override or {}).get("path")))
        base["candidates_checked"] = candidates
        base["matches"] = matches
        if not matches:
            return dict(base, status="target_not_matched")
        # Different copies in a single snapshot cannot be resolved merely by matching
        # the target text. Across snapshots, compare requested dependencies separately.
        if len(matches) > 8 or len({m["revision"] for m in matches}) != len(matches):
            return dict(base, status="ambiguous_snapshot")
        if len(matches) > 1:
            return dict(base, status="ready_consensus", candidates=matches,
                        verification="each_requested_dependency_must_match_across_candidates")
        return dict(base, status="ready", pinned=matches[0],
                    verification="explicit_snapshot_target_match" if override else "unique_match_in_commit_and_parents")
    except (ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        return dict(base, status="context_unavailable", detail=str(exc)[:450])


def guards_of(node, data):
    result, parent = [], node.parent
    while parent:
        if parent.type.startswith("preproc_if") or parent.type in {"preproc_else", "preproc_elif"}:
            result.append(text_of(parent, data).splitlines()[0])
        parent = parent.parent
    return list(reversed(result))


def units_for(tree, data, symbol, kind):
    seen, result = set(), []
    definitions = {"function_definition", "type_definition", "struct_specifier", "union_specifier",
                   "enum_specifier", "declaration", "preproc_def", "preproc_function_def"}
    for node in walk(tree.root_node):
        unit = None
        if kind == "definition" and node.type in definitions:
            names = {declared_name(node, data)}
            if node.type in {"declaration", "type_definition"}:
                for child in node.children_by_field_name("declarator"):
                    names.add(declared_name(child, data) or text_of(child, data))
            if symbol in names:
                unit = node
        elif kind == "references" and node.type in {"identifier", "field_identifier", "type_identifier"} and text_of(node, data) == symbol:
            unit = node
            while unit.parent and unit.type not in definitions:
                unit = unit.parent
            # Include the whole enclosing function, not just an inner declaration.
            parent = unit.parent
            while parent:
                if parent.type == "function_definition":
                    unit = parent
                    break
                parent = parent.parent
            if unit.type not in definitions:
                unit = None
        if unit is not None:
            key = unit.start_byte, unit.end_byte
            if key not in seen:
                seen.add(key)
                result.append(unit)
    return result


@lru_cache(maxsize=16)
def tracked_sources(repo, revision):
    result = {}
    for entry in git(repo, 'ls-tree', '-r', '-l', '-z', revision).split(b'\0'):
        if not entry:
            continue
        metadata, path = entry.split(b'\t', 1)
        mode, kind, blob, size = metadata.decode().split()
        name = path.decode('utf-8')
        if kind == 'blob' and mode in {'100644', '100755'} and Path(name).suffix.lower() in {
                '.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx'}:
            result[name] = (blob, int(size))
    return result


def batch_sources(repo, revision, paths, *, byte_limit=32 * 1024 * 1024):
    """One bounded cat-file batch; no checkout and no lossy source decoding."""
    catalog, selected, errors, used = tracked_sources(repo, revision), [], [], 0
    for path in paths:
        entry = catalog.get(path)
        if not entry or entry[1] > 4 * 1024 * 1024 or used + entry[1] > byte_limit:
            errors.append({'path': path, 'error': 'not regular source or snapshot read budget exceeded'})
            continue
        selected.append((path, *entry))
        used += entry[1]
    if not selected:
        return {}, errors
    raw = git(repo, 'cat-file', '--batch', input_data=''.join(blob + '\n' for _, blob, _ in selected).encode())
    result, position = {}, 0
    for path, expected_blob, expected_size in selected:
        end = raw.index(b'\n', position)
        blob, kind, size = raw[position:end].decode().split()
        position = end + 1
        if blob != expected_blob or kind != 'blob' or int(size) != expected_size:
            raise ValueError('Unexpected Git batch source object')
        data = raw[position:position + expected_size]
        position += expected_size + 1
        if b'\0' in data:
            errors.append({'path': path, 'error': 'binary source'})
        else:
            result[path] = (data, blob)
    return result, errors


@lru_cache(maxsize=64)
def include_paths(repo, revision, path):
    """Textual include reachability, not a claim that conditional branches are active."""
    catalog = tracked_sources(repo, revision)
    reached, frontier = {path}, [path]
    for _ in range(3):
        following = []
        for current in frontier:
            data = source_bytes(repo, catalog[current][0])
            for raw in re.findall(rb'^\s*#\s*include\s*["<]([^">\r\n]+)[">]', data, re.M):
                name = raw.decode('utf-8', 'replace')
                possible = [normpath(join(dirname(current), name)), name, 'include/' + name]
                found = next((p for p in possible if p in catalog), None)
                if found and found not in reached and len(reached) < 64:
                    reached.add(found)
                    following.append(found)
        frontier = following
        if not frontier:
            break
    return frozenset(reached)


def definition_hint(data, symbol):
    word = re.escape(symbol.encode())
    patterns = (rb'^\s*#\s*define\s+' + word + rb'\b',
                rb'\b(?:struct|union|enum)\s+' + word + rb'\s*\{',
                rb'\b' + word + rb'\s*\([^;{}]*\)\s*\{',
                rb'\btypedef(?:[^;{]|\{[^}]*\})*\b' + word + rb'\s*;')
    return any(re.search(p, data, re.M) for p in patterns)


def unit_role(unit):
    if unit.type == 'function_definition':
        return 'implementation'
    if unit.type in {'preproc_def', 'preproc_function_def'}:
        return 'macro_definition'
    if unit.type in {'struct_specifier', 'union_specifier', 'enum_specifier'}:
        return 'type_definition' if unit.child_by_field_name('body') else 'forward_declaration'
    if unit.type == 'declaration':
        return 'declaration'
    if unit.type == 'type_definition':
        return 'type_alias'
    return unit.type


def has_symbol_write(unit, data, symbol):
    """Ranking hint only: AST assignment/initializer/update, not alias analysis."""
    for node in walk(unit):
        target = None
        if node.type == 'assignment_expression':
            target = node.child_by_field_name('left')
        elif node.type == 'init_declarator':
            target = node.child_by_field_name('declarator')
        elif node.type == 'update_expression':
            target = node.child_by_field_name('argument')
        # A symbol used only as an array index is not itself assigned.
        while target and target.type in {'subscript_expression', 'pointer_expression', 'parenthesized_expression'}:
            target = (target.child_by_field_name('argument') or
                      (target.named_children[0] if target.named_children else None))
        if target and target.type == 'field_expression':
            target = target.child_by_field_name('field')
        if target and target.type in {'identifier', 'field_identifier'} and text_of(target, data) == symbol:
            return True
    return False


def write_intent(request):
    return request.get('lookup_intent') in {'assignment', 'assignments', 'allocation', 'initialization', 'initializer'}


def write_hint(data, symbol):
    # Prioritize candidate files before the AST budget. This is not a vulnerability rule.
    return re.search(rb'\b' + re.escape(symbol.encode()) +
                     rb'\s*(?:\[[^\]\n]*\]\s*)*(?:=(?!=)|\+=|-=|\*=|/=|\+\+|--)', data) is not None


class ContextProvider:
    def __init__(self, entry, source, *, max_chars=24000):
        self.entry, self.source, self.max_chars = entry, source, max_chars

    def _lookup(self, pinned, request):
        repo, target = self.entry['repo'], self.entry['target']
        symbol, kind = request['symbol'], request['kind']
        files = grep_files(repo, pinned['revision'], symbol)
        includes = include_paths(repo, pinned['revision'], pinned['path'])
        files.sort(key=lambda p: (p != pinned['path'], p not in includes,
                                 Path(p).suffix not in {'.h', '.hpp', '.hh', '.hxx'}, p))
        lookup = dict(request, supplied=0, skipped=0, matching_files=len(files),
                      searched_files=0, text_scanned_files=0, file_limit_reached=len(files) > 512)
        sources, errors = batch_sources(repo, pinned['revision'], files[:512])
        if errors:
            lookup['read_errors'] = errors
        lookup['text_scanned_files'] = len(sources)
        eligible = [p for p in sources if kind != 'definition' or
                    definition_hint(sources[p][0], symbol) or p in includes or
                    Path(p).suffix.lower() in {'.h', '.hpp', '.hh', '.hxx'}]
        ranked = sorted(eligible, key=lambda p: (
            write_intent(request) and not write_hint(sources[p][0], symbol),
            not definition_hint(sources[p][0], symbol) if kind == 'definition' else p != pinned['path'],
            p not in includes, p != pinned['path'], p))
        lookup['parse_limit_reached'] = len(ranked) > 96
        candidates = []
        for path in ranked[:96]:
            lookup['searched_files'] += 1
            data, blob = sources[path]
            grammar = 'cpp' if Path(path).suffix.lower() in {'.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'} else target['language']
            tree = parser_for(grammar).parse(data)
            for unit in units_for(tree, data, symbol, kind):
                if (path == pinned['path'] and unit.start_point.row + 1 >= pinned['start_line']
                        and unit.end_point.row + 1 <= pinned['end_line']):
                    continue
                role = unit_role(unit)
                if role == 'forward_declaration':
                    continue
                code, encoding = decode_text(data[unit.start_byte:unit.end_byte])
                write_match = has_symbol_write(unit, data, symbol) if write_intent(request) else False
                rank = (write_intent(request) and not write_match,
                        role in {'declaration', 'type_alias'}, path not in includes,
                        path != pinned['path'], Path(path).parent != Path(pinned['path']).parent,
                        unit.has_error, path, unit.start_byte)
                candidates.append((rank, {'path': path, 'blob': blob,
                    'start_line': unit.start_point.row + 1, 'end_line': unit.end_point.row + 1,
                    'unit_type': unit.type, 'role': role, 'code': code, 'sha256': digest(code),
                    'encoding': encoding, 'parser_has_error': unit.has_error,
                    'guards': guards_of(unit, data), 'include_reachable': path in includes,
                    'symbol': symbol, 'kind': kind,
                    'write_match': write_match,
                    'tokens_sha256': token_digest(data[unit.start_byte:unit.end_byte])}))
        # An included macro/type header is more relevant than an unrelated platform
        # header. Preserve different branches within that relevant header.
        relevant_headers = [s for _, s in candidates if s['include_reachable'] and
                            s['role'] in {'macro_definition', 'type_definition', 'type_alias'}]
        if relevant_headers:
            candidates = [(r, s) for r, s in candidates if s['include_reachable'] or
                          s['role'] not in {'macro_definition', 'type_definition', 'type_alias'}]
        unique, units = set(), []
        for _, snippet in sorted(candidates, key=lambda pair: pair[0]):
            identity = snippet['tokens_sha256'], snippet['role'], tuple(snippet['guards'])
            if identity not in unique:
                unique.add(identity)
                units.append(snippet)
        lookup['matched_units'] = len(units)
        lookup['coverage'] = 'bounded_lookup; not complete call graph or build resolution'
        return units, lookup

    def __call__(self, requests):
        entry = self.entry
        result = {'status': entry['status'], 'snippets': [], 'lookups': [], 'notes': [],
                  'input_source_sha256': digest(self.source), 'max_chars': self.max_chars}
        if entry['status'] not in READY:
            result['notes'].append('未获得可核查的仓库版本；只提供目标函数，缺失资料不能推定为安全。')
            return result
        if entry['source_sha256'] != digest(self.source):
            raise ValueError('Context belongs to another source')
        pins = entry.get('candidates', [entry.get('pinned')])
        for pin in pins:
            if pin not in find_target(entry['repo'], pin['revision'], entry['target'], pin['path']):
                raise ValueError('Pinned repository target changed or disappeared')
        result['verification'] = entry['verification']
        result['candidate_count'] = len(pins)
        if len(pins) == 1:
            result['pinned'] = pins[0]
        else:
            result['candidates'] = pins
        result['notes'].append('按需检索不是完整调用图；包含关系仅按源码文本解析，构建配置仍未核实。')
        used, seen = 0, set()
        for request in requests[:6]:
            variants = [self._lookup(pin, request) for pin in pins]
            units, lookup = variants[0]
            if len(variants) > 1:
                signatures = [{(s['tokens_sha256'], s['role'], tuple(s['guards'])) for s in v[0]} for v in variants]
                complete = all(not v[1]['file_limit_reached'] and not v[1]['parse_limit_reached'] and
                               not v[1].get('read_errors') for v in variants)
                common = set.intersection(*signatures) if signatures else set()
                # Only expose exact common fragments; never select a convenient version.
                units = [s for s in units if (s['tokens_sha256'], s['role'], tuple(s['guards'])) in common] if complete else []
                lookup['snapshot_consensus'] = 'equal_fragments_only' if complete else 'lookup_incomplete'
                lookup['ambiguous_units_withheld'] = len(set.union(*signatures) - common)
                lookup['candidate_lookups'] = [dict(v[1]) for v in variants]
                if signatures and any(s != signatures[0] for s in signatures[1:]):
                    result['notes'].append('某些辅助定义在候选版本中不同；仅提供逐片段一致的部分，差异部分不作事实依据。')
            result['lookups'].append(lookup)
            lookup['supplied_refs'] = []
            for snippet in units:
                identity = snippet['tokens_sha256'], snippet['role'], tuple(snippet['guards'])
                if lookup['supplied'] >= 2:
                    lookup['skipped'] += 1
                    continue
                if identity in seen:
                    existing = next(s for s in result['snippets'] if
                        (s['tokens_sha256'], s['role'], tuple(s['guards'])) == identity)
                    lookup['supplied_refs'].append(existing['ref'])
                    lookup['supplied'] += 1
                    continue
                if len(snippet['code']) > 9000 or used + len(snippet['code']) > self.max_chars:
                    lookup['skipped'] += 1
                    continue
                seen.add(identity)
                used += len(snippet['code'])
                snippet['ref'] = 'C' + str(len(result['snippets']) + 1)
                result['snippets'].append(snippet)
                lookup['supplied'] += 1
                lookup['supplied_refs'].append(snippet['ref'])
            lookup['implementation_supplied'] = any(s['ref'] in lookup['supplied_refs'] and
                                                   s['role'] == 'implementation' for s in result['snippets'])
            lookup['supplied_roles'] = sorted({s['role'] for s in result['snippets']
                                               if s['ref'] in lookup['supplied_refs']})
            if write_intent(request):
                lookup['write_ranking_note'] = 'Assignment-like syntax prioritized; not complete allocation/type/alias analysis'
            if 'requested_symbol' in request:
                result['notes'].append('字段表达式按末端标识符检索；同名字段可能属于不同类型，需核对所属对象。')
        result['supplied_chars'] = used
        return result


def model_context(context):
    """Strict allowlist: no dataset labels, commits, repo paths or metadata."""
    snippets = [{key: item[key] for key in ("ref", "path", "start_line", "end_line", "unit_type", "code", "guards", "parser_has_error", "role", "encoding", "include_reachable", "symbol", "kind", "write_match") if key in item}
                for item in context.get("snippets", [])]
    lookups = [{key: item[key] for key in ("symbol", "kind", "question", "supplied", "skipped", "file_limit_reached", "parse_limit_reached", "implementation_supplied", "snapshot_consensus", "ambiguous_units_withheld", "supplied_refs", "retrieved_units", "supplied_roles", "lookup_intent", "requested_symbol", "write_ranking_note") if key in item}
               for item in context.get("lookups", [])]
    return json.dumps({"snapshot_status": context["status"], "snippets": snippets,
                       "lookup_coverage": lookups, "notes": context.get("notes", [])}, ensure_ascii=False)


def read_index(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    payload = {key: value for key, value in data.items() if key != "integrity_sha256"}
    if data.get("schema") != SCHEMA or data.get("integrity_sha256") != digest(canonical(payload)):
        raise ValueError("Invalid context index or checksum; rebuild it")
    return data

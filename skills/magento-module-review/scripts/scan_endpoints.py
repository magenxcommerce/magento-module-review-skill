#!/usr/bin/env python3
"""Find every entry point of a Magento 2 module and flag risky patterns.

Static and offline: reads files, never runs module code, never opens a socket.
Works for any vendor and any surface: REST/SOAP, GraphQL, storefront and admin
controllers, custom routers, standalone scripts, URLs used by JS and templates.

    scan_endpoints.py PATH [--module Vendor_Name ...] [--out endpoints.json] [--md surface.md]

PATH is a module, a package holding several modules, or a Magento root (then
pass --module). Signals are leads for a reviewer, not findings: regexes cannot
see guards that live in another class.

Standard library only, Python 3.8+.
"""
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter

SKIP_DIRS = {".git", "node_modules", "Test", "Tests", "tests", "dev", "generated", "var"}
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Names that say "this only reads". An allow-list on purpose: the live probe
# sends a GET to a storefront controller only when this matches, because a
# Magento GET controller is free to change state.
READ_NAME = re.compile(
    r"^(index|view|list|listing|show|search|suggest|get\w*|load|info|detail|details|grid|rss|feed|"
    r"count|status|fetch\w*|find\w*|is[A-Z]\w*|has[A-Z]\w*)$", re.I)
WRITE_CALL = re.compile(
    r"(?:->|::)(save|saveMultiple|delete\w*|remove\w*|insert\w*|update\w*|truncate\w*|submit\w*|place\w*|"
    r"cancel\w*|refund\w*|capture\w*|invoice\w*|setCustomerAsLoggedIn|setCustomerDataAsLoggedIn|loginById|"
    r"subscribe\w*|unsubscribe\w*|sendMessage|publish|addProduct|collectTotals|process\w*|import\w*|"
    r"clean\w*|flush\w*|write\w*|changePassword|resetPassword|generate\w*Token|createCustomerAccessToken)\s*\(")
AUTH_HINT = re.compile(
    r"getIsCustomer|GraphQlAuthorizationException|GraphQlAuthenticationException|GetCustomer\b|isLoggedIn|"
    r"isAllowed\s*\(|hash_equals|hash_hmac|openssl_verify|AuthorizationException|validateForCustomer|"
    r"MaskedQuoteIdToQuoteId|GetCartForUser|authenticate\s*\(|[vV]erifySignature|[vV]alidateSignature|[cC]heckSignature|"
    # comparing the owner of a loaded object, in either order
    r"get(?:Customer|Author|User|Owner|Seller|Vendor)Id\(\)\s*[!=]==?|[!=]==?\s*(?:\(int\)\s*)?\$[\w>()-]*get(?:Customer|Author|User|Owner|Seller|Vendor)Id\(\)")
OBJECT_ARG = re.compile(r"(^|_)(id|ids|email|order|customer|quote|cart|invoice|increment|account|user|file|filename|path|url|redirect)"
                        r"(_|$)|Id$|Ids$|Email$|Url$|File$|Path$", re.I)

# code, severity, regex, message. Run on PHP with comments blanked out.
SINKS = [
    ("code-exec", "critical", r"(?<![\w>:$])(eval|assert|create_function)\s*\(\s*(?!true|false)", "Evaluates code from a string"),
    ("shell-exec", "critical", r"(?<![\w>:$])(exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(", "Runs a shell command"),
    ("obfuscated", "critical", r"(eval|assert)\s*\(\s*(gzinflate|gzuncompress|str_rot13|base64_decode)|(gzinflate|gzuncompress)\s*\(\s*base64_decode", "Obfuscated payload"),
    ("unserialize", "high", r"(?<![\w>:$])unserialize\s*\((?![^;]*allowed_classes)", "Native unserialize without allowed_classes"),
    ("superglobal", "high", r"\$_(?-i:GET|POST|REQUEST|COOKIE|FILES)\b", "Reads a superglobal, bypassing the request object"),
    ("dynamic-include", "high", r"(?<![\w>:$])(?<!function )(include|require)(_once)?\s*\(?\s*\$", "Includes a path held in a variable"),
    ("sql-concat", "high", r"->\s*(query|fetchAll|fetchRow|fetchOne|fetchCol|fetchPairs|rawQuery|multiQuery)\s*\(\s*(\"[^\"]*(\{\$|\$\w)|'[^']*'\s*\.\s*\$|\"[^\"]*\"\s*\.\s*\$)", "SQL built by string concatenation"),
    ("where-concat", "medium", r"->\s*(where|orWhere|having|order|columns|joinLeft|joinInner)\s*\(\s*(\"[^\"]*(\{\$|\$\w)|'[^']*'\s*\.\s*\$|\"[^\"]*\"\s*\.\s*\$)", "Select clause built by string concatenation"),
    ("tls-verify-off", "high", r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*(,|=>)\s*(false|0)|['\"]verify(peer|_peer|host)?['\"]\s*=>\s*(false|0)|setOption\([^)]*VERIFY[^)]*(false|0)\)", "TLS verification switched off"),
    ("admin-user-write", "high", r"Magento\\User\\Model\\User(Factory)?\b|admin_user\b", "Touches admin user accounts"),
    ("raw-upload", "high", r"move_uploaded_file\s*\(", "Raw file upload handling"),
    ("uploader", "medium", r"(UploaderFactory|MediaStorage\\Model\\File\\Uploader|setAllowedExtensions)\b", "File upload: check extension list, MIME, target directory"),
    ("file-write", "medium", r"(?<![\w>:$])(file_put_contents|fopen|unlink|rename|copy)\s*\(\s*\$|->\s*writeFile\s*\(", "Writes or deletes a file at a variable path"),
    ("ssrf-candidate", "medium", r"(?<![\w>:$])(file_get_contents|curl_init|get_headers|simplexml_load_file)\s*\(\s*\$", "Fetches a location held in a variable"),
    ("xxe-candidate", "medium", r"LIBXML_NOENT|libxml_disable_entity_loader\s*\(\s*false", "XML entity substitution enabled"),
    ("cors-wildcard", "medium", r"Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]?\s*\*", "CORS open to every origin"),
    ("weak-token", "medium", r"(token|hash|secret|key|nonce|code|password)\w*['\"\]]*\s*=>?\s*(md5|sha1|uniqid|mt_rand|rand|crc32)\s*\(", "Security value from a weak or predictable source"),
    ("exception-to-client", "low", r"->\s*(setBody|setContents|appendBody|setData|representJson)\s*\([^;]*->\s*(getMessage|getTraceAsString)\s*\(", "Exception text returned to the client"),
    ("object-manager", "low", r"ObjectManager::getInstance\s*\(", "Direct ObjectManager use"),
    ("debug-left", "low", r"(?<![\w>:$])(var_dump|print_r|phpinfo|debug_backtrace)\s*\((?![^;]*,\s*true)", "Debug output left in code"),
    ("hard-exit", "low", r"(?<![\w>:$])(die|exit)\s*[(;]", "Terminates the request, skipping Magento shutdown"),
]
SINKS = [(c, s, re.compile(r, re.I), m) for c, s, r, m in SINKS]
SECRET = re.compile(r"(?i)(api[_-]?key|secret|passw(or)?d|private[_-]?key|access[_-]?token)\w*['\"]?\s*(=>|=)\s*['\"]([A-Za-z0-9+/_\-]{16,})['\"]")
PRIVATE_KEY = re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")


# Arguments that name public catalog or content objects, not somebody's data.
CATALOG_ARG = re.compile(r"^(category|product|page|block|brand|store|website|attribute|post|tag|slot|menu|parent)s?_?(id|ids|uid|uids|url|url_key|path)$"
                         r"|^(url_key|url_path|sku|skus)$", re.I)
OPEN_MODE = re.compile(r"fopen\s*\(\s*[^;]*,\s*['\"]r[bt]?['\"]\s*\)", re.I)
USER_WRITE = re.compile(r"->\s*(save|delete|insert\w*|update|setRoleId|setPassword)\s*\(|\b(INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+[`{$'\"\w])", re.I)
SAFE_SQL_PART = re.compile(r"\.\s*\(?\s*\(int\)\s*\$\w|(?:\.\s*\(?|\{)\s*\$\w[\w>()-]*->\s*(?:quoteIdentifier|quoteInto|quote|getTableName|getTable|getMainTable)\s*\(", re.I)
LITERAL = r"(?:'[^'$]*'|\"[^\"$]*\"|\d+)"
LITERAL_TERNARY = re.compile(r"^[^?]+\?\s*" + LITERAL + r"\s*:\s*" + LITERAL + r"\s*;?$", re.S)


def blank_comments(src):
    """Replace PHP comments with spaces, keeping strings and line numbers."""
    out, i, n, quote = [], 0, len(src), None
    while i < n:
        c, two = src[i], src[i:i + 2]
        if quote:
            if c == "\\" and i + 1 < n:
                out.append(two)
                i += 2
                continue
            if c == quote:
                quote = None
            out.append(c)
            i += 1
        elif c in "'\"`":
            quote = c
            out.append(c)
            i += 1
        elif two == "/*":
            end = src.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", src[i:end]))
            i = end
        elif two == "//" or (c == "#" and two != "#["):
            end = src.find("\n", i)
            end = n if end < 0 else end
            close = src.find("?>", i, end)
            end = close if close >= 0 else end
            out.append(" " * (end - i))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def blank_comments_template(src):
    """Templates mix HTML and PHP: an apostrophe in HTML text is not a string."""
    return re.sub(r"<\?(?:php|=)?.*?(?:\?>|\Z)", lambda m: blank_comments(m.group(0)), src, flags=re.S)


def php_only(src):
    """Blank everything outside <?php ... ?>, keeping offsets."""
    out, last = [], 0
    for m in re.finditer(r"<\?(?:php|=)?.*?(?:\?>|\Z)", src, re.S):
        out += [re.sub(r"[^\n]", " ", src[last:m.start()]), m.group(0)]
        last = m.end()
    return "".join(out) + re.sub(r"[^\n]", " ", src[last:])


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def body_from(src, pos):
    """Source of the {...} block that opens at or after pos."""
    start = src.find("{", pos)
    semi = src.find(";", pos)
    if start < 0 or (0 <= semi < start):
        return ""
    depth, i, quote = 0, start, None
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
        i += 1
    return src[start:]


class PhpClass:
    def __init__(self, fqcn, rel, src, pos, kind, abstract, parent, interfaces, uses, namespace):
        self.fqcn, self.rel, self.src, self.kind, self.abstract = fqcn, rel, src, kind, abstract
        self.line = line_of(src, pos)
        self.uses, self.namespace = uses, namespace
        self.parent = self.resolve(parent) if parent else None
        self.interfaces = [self.resolve(i) for i in interfaces]

    def resolve(self, name):
        name = name.strip()
        if name.startswith("\\"):
            return name[1:]
        head, _, tail = name.partition("\\")
        base = self.uses.get(head)
        if base:
            return base + ("\\" + tail if tail else "")
        return (self.namespace + "\\" if self.namespace else "") + name

    def method(self, name):
        m = re.search(r"function\s+&?" + re.escape(name) + r"\s*\(", self.src, re.I)
        return (line_of(self.src, m.start()), body_from(self.src, m.end())) if m else (None, "")


def parse_php(rel, src):
    ns = re.search(r"^\s*(?:<\?php\s+)?namespace\s+([\w\\]+)\s*[;{]", src, re.M)
    ns = ns.group(1) if ns else ""
    m = re.search(r"^[ \t]*((?:(?:abstract|final|readonly)\s+)*)(class|interface|trait|enum)\s+(\w+)"
                  r"(?:\s*:\s*\w+)?(?:\s+extends\s+([\w\\,\s]+?))?(?:\s+implements\s+([\w\\,\s]+?))?\s*\{", src, re.M)
    if not m:
        return None
    uses = {}
    for u in re.finditer(r"^\s*use\s+([\w\\]+)(?:\s+as\s+(\w+))?\s*;", src[:m.start()], re.M):
        uses[u.group(2) or u.group(1).split("\\")[-1]] = u.group(1).lstrip("\\")
    for u in re.finditer(r"^\s*use\s+([\w\\]+)\\\{([^}]*)\}\s*;", src[:m.start()], re.M):
        for part in filter(None, (p.strip() for p in u.group(2).split(","))):
            name, _, alias = part.partition(" as ")
            uses[alias.strip() or name.strip().split("\\")[-1]] = u.group(1).lstrip("\\") + "\\" + name.strip()
    split = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else []
    parents, interfaces = split(m.group(4)), split(m.group(5))
    if m.group(2) == "interface":
        interfaces, parents = parents, []
    return PhpClass((ns + "\\" if ns else "") + m.group(3), rel, src, m.start(), m.group(2),
                    "abstract" in m.group(1), parents[0] if parents else None, interfaces, uses, ns)




def parse_xml(path, notes, rel):
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as e:
        notes.append(f"{rel}: unreadable ({e})")
        return None, ""
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        notes.append(f"{rel}: has DOCTYPE/ENTITY, not parsed; read it by hand")
        return None, ""
    try:
        return ET.fromstring(raw), raw.decode("utf-8", "replace")
    except ET.ParseError as e:
        notes.append(f"{rel}: XML parse error: {e}")
        return None, ""


def gql_strip(src):
    """Blank block strings and comments; keep ordinary strings (resolver class)."""
    keep = lambda m: re.sub(r"[^\n]", " ", m.group(0))
    src = re.sub(r'""".*?"""', keep, src, flags=re.S)
    return re.sub(r'"(?:\\.|[^"\\\n])*"|#[^\n]*', lambda m: keep(m) if m.group(0)[0] == "#" else m.group(0), src)


def gql_match(src, i, open_c, close_c):
    depth, quote = 0, False
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == '"':
                quote = False
        elif c == '"':
            quote = True
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(src) - 1


def gql_fields(src):
    """Yield (type, field, args, return type, directives, line) for every output type."""
    src = gql_strip(src)
    for t in re.finditer(r"(?:^|\})\s*(?:extend\s+)?(?:type|interface)\s+(\w+)\b[^{}]*\{", src, re.M):
        end = gql_match(src, t.end() - 1, "{", "}")
        i = t.end()
        while True:
            m = re.compile(r'\s*,?\s*(?:"(?:\\.|[^"\\])*"\s*)?([A-Za-z_]\w*)\s*').match(src, i, end)
            if not m:
                break
            name, line, i, args = m.group(1), line_of(src, m.start(1)), m.end(), []
            if src[i:i + 1] == "(":
                close = gql_match(src, i, "(", ")")
                args = parse_args(src[i + 1:close])
                i = close + 1
            r = re.compile(r"\s*:\s*([\[\]!\w\s]+?)(?=\s*(@|\n|,|$|\}|[A-Za-z_]\w*\s*[(:]))").match(src, i, end)
            if not r:
                break
            i, directives = r.end(), {}
            while True:
                d = re.compile(r"\s*@(\w+)\s*").match(src, i, end)
                if not d:
                    break
                i = d.end()
                text = ""
                if src[i:i + 1] == "(":
                    close = gql_match(src, i, "(", ")")
                    text, i = src[i + 1:close], close + 1
                directives[d.group(1)] = text
            yield t.group(1), name, args, r.group(1).strip(), directives, line


def parse_args(text):
    # drop directives and strings so only "name: Type" pairs remain
    text = re.sub(r"@\w+\s*(\((?:\"(?:\\.|[^\"\\])*\"|[^()\"])*\))?", " ", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', " ", text)
    return re.findall(r"([A-Za-z_]\w*)\s*:\s*[\[A-Za-z]", text)


def guard_in(cls):
    """First auth check in a class. An import of the exception is not a check."""
    for m in AUTH_HINT.finditer(cls.src):
        line = cls.src[cls.src.rfind("\n", 0, m.start()) + 1:m.end()]
        if not re.match(r"\s*use\s+[\w\\]+", line):
            return f"{m.group(0).strip()} ({cls.rel}:{line_of(cls.src, m.start())})"
    return None


class Scanner:
    def __init__(self, root, base):
        self.root, self.base = root, base
        self.classes, self.php, self.templates, self.js = {}, {}, {}, {}
        self.endpoints, self.sinks, self.notes, self.outbound = [], [], [], {}
        self.preferences, self.client_refs, self.commands = {}, [], []
        self.frontnames, self.meta = {}, {}

    def rel(self, path):
        return os.path.relpath(path, self.base)

    def load(self):
        for d, dirs, files in os.walk(self.root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x))
                             and not (d != self.root and os.path.isfile(os.path.join(d, x, "etc", "module.xml"))))
            if d == self.root and "vendor" in dirs:
                dirs.remove("vendor")
            for f in sorted(files):
                path = os.path.join(d, f)
                ext = f.rsplit(".", 1)[-1].lower()
                if ext not in ("php", "phtml", "js", "html", "phar") or os.path.islink(path):
                    continue
                rel = self.rel(path)
                if ext == "phar":
                    self.notes.append(f"{rel}: bundled phar, cannot be reviewed as source")
                    continue
                if os.path.getsize(path) > 2_000_000:
                    self.notes.append(f"{rel}: larger than 2 MB, skipped")
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
                if ext in ("js", "html"):
                    self.js[rel] = raw
                    continue
                if re.search(r"ionCube|sg_load\s*\(|SourceGuardian|Zend Guard", raw[:3000]):
                    self.notes.append(f"{rel}: encoded source, CANNOT be reviewed")
                    self.sinks.append(dict(code="encoded-source", severity="high", file=rel, line=1,
                                           message="Encoded PHP: behaviour is not reviewable", text=""))
                    continue
                if ext == "phtml":
                    self.templates[rel] = blank_comments_template(raw)
                    continue
                src = blank_comments(raw)
                self.php[rel] = src
                cls = parse_php(rel, src)
                if cls:
                    self.classes[cls.fqcn.lower()] = cls

    # ---- class graph -------------------------------------------------------
    def cls(self, fqcn):
        return self.classes.get((fqcn or "").lstrip("\\").lower())

    def chain(self, cls):
        """cls and its ancestors in this module; last item is the external parent name."""
        seen, names = [], None
        while cls and cls not in seen:
            seen.append(cls)
            names = cls.parent
            cls = self.cls(cls.parent)
        return seen, names

    def implements(self, cls):
        out, todo = set(), []
        for c in self.chain(cls)[0]:
            todo += c.interfaces
        while todo:
            i = todo.pop()
            if i in out:
                continue
            out.add(i)
            inner = self.cls(i)
            if inner:
                todo += inner.interfaces
        return out

    def collaborators(self, cls):
        """Module classes this one names, with interfaces mapped through di.xml."""
        out = []
        # a class in the same namespace, a trait for example, needs no import
        near = {cls.resolve(n) for n in re.findall(r"(?<![\w\\$>:])[A-Z]\w*", cls.src)}
        for name in list(cls.uses.values()) + sorted(near - set(cls.uses.values())):
            c = self.cls(self.preferences.get(name.lower(), name)) or self.cls(name)
            if c and c is not cls and c.kind != "interface" and c not in out:
                out.append(c)
        return out

    def handler_text(self, cls, method=None):
        chain, _ = self.chain(cls)
        if method:
            for c in chain:
                line, body = c.method(method)
                if line:
                    return c, line, body
        return cls, cls.line, "\n".join(c.src for c in chain)

    def has_auth(self, cls):
        chain, _ = self.chain(cls)
        near = chain + [x for c in chain for x in self.collaborators(c)]
        for c in near:
            hit = guard_in(c)
            if hit:
                return hit
        return None

    def far_auth(self, cls):
        """A guard two steps away: worth naming, too far to rely on."""
        first = [x for c in self.chain(cls)[0] for x in self.collaborators(c)]
        for c in (y for x in first for y in self.chain(x)[0] + self.collaborators(x)):
            hit = guard_in(c)
            if hit:
                return hit
        return None

    def writes(self, cls):
        """First write-like call in the class or the module classes it uses."""
        chain, _ = self.chain(cls)
        for c in chain + [x for c in chain for x in self.collaborators(c)]:
            for m in WRITE_CALL.finditer(c.src):
                return f"{m.group(1)}() at {c.rel}:{line_of(c.src, m.start())}"
        return None

    def params(self, text):
        found = re.findall(r"(?:getParam|getPost|getPostValue|getQuery|getQueryValue|getCookie|getHeader)\(\s*['\"]([\w\-\[\]]+)['\"]", text)
        if re.search(r"getParams\(\)|getPostValue\(\)|getContent\(\)", text):
            found.append("*")
        return sorted(set(found))

    def add(self, **kw):
        kw.setdefault("signals", [])
        kw["id"] = f"E{len(self.endpoints) + 1}"
        self.endpoints.append(kw)
        return kw

    @staticmethod
    def sig(ep, code, severity, message):
        ep["signals"].append(dict(code=code, severity=severity, message=message))

    # ---- surfaces ----------------------------------------------------------
    def etc_files(self, name):
        etc = os.path.join(self.root, "etc")
        for d, dirs, files in os.walk(etc):
            dirs.sort()
            if name in files:
                area = os.path.relpath(d, etc)
                yield "global" if area == "." else area, os.path.join(d, name)

    def read_meta(self):
        for _, p in self.etc_files("module.xml"):
            tree, _t = parse_xml(p, self.notes, self.rel(p))
            if tree is not None and tree.find("module") is not None:
                self.meta["name"] = tree.find("module").get("name")
        for d in (self.root, os.path.dirname(self.root), os.path.dirname(os.path.dirname(self.root))):
            p = os.path.join(d, "composer.json")
            if os.path.isfile(p) and os.path.realpath(d).startswith(os.path.realpath(self.base)):
                try:
                    with open(p, encoding="utf-8") as fh:
                        c = json.load(fh)
                    self.meta.update(package=c.get("name"), version=c.get("version"),
                                     php=(c.get("require") or {}).get("php"))
                    break
                except (ValueError, OSError, AttributeError) as e:
                    self.notes.append(f"{self.rel(p)}: {e}")

    def read_di(self):
        for area, p in self.etc_files("di.xml"):
            tree, raw = parse_xml(p, self.notes, self.rel(p))
            if tree is None:
                continue
            for pref in tree.iter("preference"):
                f, t = (pref.get("for") or "").lstrip("\\"), (pref.get("type") or "").lstrip("\\")
                self.preferences[f.lower()] = t
            for t in tree.iter("type"):
                name = (t.get("name") or "").lstrip("\\")
                if name.endswith("RouterList"):
                    for item in t.iter("item"):
                        if item.get("name") == "class" and item.text:
                            cls = self.cls(item.text.strip())
                            self.add(type="router", area=area, methods=["*"], path="(custom router)",
                                     auth="unknown", handler=item.text.strip(),
                                     file=cls.rel if cls else self.rel(p), line=cls.line if cls else 1,
                                     params=[], writes=None, probe="manual",
                                     probe_reason="URLs are computed in code; read match() and declare them as live endpoints")
                if name.endswith("CommandListInterface") or name.endswith("CommandList"):
                    self.commands += [i.text.strip() for i in t.iter("item") if i.text and "\\" in i.text]
                for plugin in t.iter("plugin"):
                    if re.search(r"CsrfValidator|FormKey\\Validator|Action\\Plugin\\Authentication|AuthorizationInterface|Webapi.*Authorization", name):
                        self.sinks.append(dict(code="security-plugin", severity="high", file=self.rel(p),
                                               line=line_of(raw, max(raw.find(plugin.get("name") or "\0"), 0)),
                                               message=f"Plugin on security class {name}; affects the whole store", text=plugin.get("type") or "disabled"))

    def scan_rest(self):
        for _, p in self.etc_files("webapi.xml"):
            rel = self.rel(p)
            tree, raw = parse_xml(p, self.notes, rel)
            if tree is None:
                continue
            offset = 0
            for r in tree.iter("route"):
                hit = re.compile(r"<route\b").search(raw, offset)
                line = line_of(raw, hit.start()) if hit else 1
                offset = hit.end() if hit else offset
                svc, url = r.find("service"), r.get("url") or ""
                iface = (svc.get("class") or "").lstrip("\\") if svc is not None else ""
                method = svc.get("method") if svc is not None else ""
                acl = [x.get("ref") for x in r.iter("resource")]
                forced = {x.get("name"): x.text for x in r.iter("parameter") if x.get("force") == "true"}
                verb = r.get("method") or "GET"
                auth = "anonymous" if "anonymous" in acl else "customer" if "self" in acl else "acl:" + ",".join(filter(None, acl))
                impl = self.cls(self.preferences.get(iface.lower(), "")) or self.cls(iface)
                body, writes, guard = "", None, None
                if impl and impl.kind != "interface":
                    _, _, body = self.handler_text(impl, method)
                    writes, guard = self.writes(impl), self.has_auth(impl)
                path_params = re.findall(r":(\w+)", url)
                ep = self.add(type="rest", area="webapi_rest", methods=[verb], path="/rest" + url, auth=auth,
                              handler=f"{impl.fqcn if impl else iface}::{method}", file=impl.rel if impl else rel,
                              line=(impl.method(method)[0] or impl.line) if impl else line,
                              declared=f"{rel}:{line}", params=path_params, forced=forced, writes=writes, guard=guard)
                if auth == "anonymous" and verb != "GET":
                    self.sig(ep, "anon-rest-write", "critical" if writes and not guard else "high",
                             "Anyone can call this write route" + (f"; possible guard: {guard}" if guard else "; no guard seen in the handler"))
                if auth == "anonymous" and any(OBJECT_ARG.search(x) for x in path_params):
                    self.sig(ep, "anon-rest-object", "high", f"Anonymous route addresses an object by {', '.join(path_params)}: check for IDOR")
                if auth == "customer" and not any("%customer_id%" in (v or "") or "%cart_id%" in (v or "") for v in forced.values()):
                    own = impl and any("UserContextInterface" in c.src for c in self.chain(impl)[0])
                    self.sig(ep, "self-without-force", "low" if own else "high", "'self' route does not force the customer or cart id: " +
                             ("handler has the user context, check it uses it" if own else "caller may choose whose data is used"))
                if any((a or "") == "Magento_Backend::admin" for a in acl):
                    self.sig(ep, "broad-acl", "medium", "Uses Magento_Backend::admin, which every admin role holds")
                if verb == "GET" and body and not READ_NAME.match(method or "") and WRITE_CALL.search(body):
                    self.sig(ep, "get-writes", "medium", "GET route calls a write method")
                if not acl:
                    self.sig(ep, "no-resource", "high", "Route declares no resource")
                if verb != "GET":
                    ep.update(probe="schema-only", probe_reason="write route: checked through the REST schema, never called")
                elif auth == "anonymous" and path_params:
                    ep.update(probe="needs-params", probe_reason="supply sample values from a test account")
                elif not READ_NAME.match(method or "") and (auth == "anonymous" or WRITE_CALL.search(body)):
                    ep.update(probe="schema-only", probe_reason="service method name does not look read-only")
                else:
                    ep.update(probe="get", probe_reason="")

    def scan_graphql(self):
        for _, p in self.etc_files("schema.graphqls"):
            rel = self.rel(p)
            with open(p, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            for root, name, args, ret, directives, line in gql_fields(src):
                m = re.search(r'class\s*:\s*"([^"]+)"', directives.get("resolver", ""))
                fqcn = re.sub(r"\\+", r"\\", m.group(1)).lstrip("\\") if m else ""
                cls = self.cls(fqcn)
                guard = self.has_auth(cls) if cls else None
                if root not in ("Query", "Mutation"):
                    if fqcn:
                        self.add(type="graphql-field", area="graphql", methods=["field"], path=f"{root}.{name}", returns=ret,
                                 auth="guarded" if guard else "parent decides", guard=guard, handler=fqcn,
                                 file=cls.rel if cls else rel, line=cls.line if cls else line, declared=f"{rel}:{line}",
                                 params=args, writes=self.writes(cls) if cls else None, probe="manual",
                                 probe_reason=f"runs inside every query that returns {root}: check who can reach that type")
                    continue
                cache = directives.get("cache")
                ep = self.add(type="graphql", area="graphql", methods=[root.lower()], path=name, returns=ret,
                              auth="guarded" if guard else "none seen", guard=guard, handler=fqcn or "(none)",
                              file=cls.rel if cls else rel, line=cls.line if cls else line, declared=f"{rel}:{line}",
                              params=args, writes=self.writes(cls) if cls else None, probe="validate",
                              probe_reason="presence only, through a query that always fails validation")
                if fqcn and not cls:
                    self.notes.append(f"{rel}:{line}: resolver {fqcn} is not in this module")
                far = self.far_auth(cls) if cls and not guard else None
                if far:
                    ep.update(auth="maybe guarded", guard=far)
                hint = f"; possible guard two classes away: {far}" if far else ""
                refs = [a for a in args if OBJECT_ARG.search(a)]
                if root == "Mutation" and cls and not guard:
                    self.sig(ep, "gql-mutation-no-auth", "medium" if far else "high",
                             "Mutation resolver has no visible auth, ownership or signature check" + hint)
                if root == "Query" and cls and not guard and refs:
                    public = all(CATALOG_ARG.search(a) for a in refs)
                    self.sig(ep, "gql-object-no-auth", "low" if public else "medium" if far else "high",
                             f"Query takes object reference ({', '.join(refs)}) with no visible ownership check" +
                             ("; the names look like public catalog data" if public else "") + hint)
                if root == "Query" and guard and cache is not None and "cacheable" not in cache:
                    self.sig(ep, "gql-private-cached", "high", "Query has an auth check and also @cache: one customer's data may be served to another")

    def route_map(self):
        for area in ("frontend", "adminhtml"):
            p = os.path.join(self.root, "etc", area, "routes.xml")
            if not os.path.isfile(p):
                continue
            tree, _ = parse_xml(p, self.notes, self.rel(p))
            if tree is None:
                continue
            for r in tree.iter("route"):
                mods = [m.get("name") for m in r.iter("module")]
                front = r.get("frontName") or {"adminhtml": "admin"}.get(r.get("id"), r.get("id"))
                if self.meta.get("name") in mods or not self.meta.get("name"):
                    self.frontnames.setdefault(area, []).append(front)

    def scan_controllers(self):
        prefix = (self.meta.get("name") or "").replace("_", "\\").lower() + "\\controller\\"
        for cls in list(self.classes.values()):
            low = cls.fqcn.lower()
            if cls.kind != "class" or cls.abstract or not low.startswith(prefix):
                continue
            chain, external = self.chain(cls)
            if not any(c.method("execute")[0] for c in chain):
                continue
            parts = cls.fqcn[len(prefix):].split("\\")
            admin = parts[0].lower() == "adminhtml"
            if admin:
                parts = parts[1:]
            area = "adminhtml" if admin else "frontend"
            fronts = self.frontnames.get(area)
            action = parts[-1]
            if action.lower().endswith("action") and action.lower()[:-6] in RESERVED:
                action = action[:-6]
            tail = ("_".join(parts[:-1]) or "index").lower() + "/" + action.lower()
            ifaces = self.implements(cls)
            verbs = [v for v in ("GET", "POST", "PUT", "PATCH", "DELETE")
                     if any(i.endswith(f"\\Http{v.capitalize()}ActionInterface") for i in ifaces)]
            owner, line, body = self.handler_text(cls, "execute")
            allsrc = "\n".join(c.src for c in chain)
            writes = None
            m = WRITE_CALL.search(allsrc)
            if m:
                writes = f"{m.group(1)}() in {cls.rel}"
            writes = writes or self.writes(cls)
            guard = self.has_auth(cls)
            ep = self.add(type=area, area=area, methods=verbs or ["ANY"],
                          path=f"/{(('{admin}/') if admin else '')}{(fronts or ['?'])[0]}/{tail}",
                          auth="", guard=guard, handler=cls.fqcn, file=owner.rel, line=line,
                          params=self.params(allsrc), writes=writes)
            if not fronts:
                self.sig(ep, "no-route", "info", f"Controller exists but no {area} routes.xml entry: unreachable unless another module maps it")
            readable = bool(READ_NAME.match(action)) and not WRITE_CALL.search(allsrc) and (not verbs or "GET" in verbs)
            if admin:
                self.check_admin(ep, cls, chain, external, allsrc, action)
            else:
                ep["auth"] = "guarded" if guard else "public"
                if "GET" in (verbs or ["GET"]) and WRITE_CALL.search(allsrc):
                    self.sig(ep, "get-state-change", "high" if verbs else "medium",
                             f"Reachable by GET{'' if verbs else ' (no Http*ActionInterface)'} and calls {writes}: no form key check applies to GET")
                if any(OBJECT_ARG.search(x) for x in ep["params"]) and not guard:
                    self.sig(ep, "object-param-no-auth", "high" if ep["writes"] else "medium", f"Takes {', '.join(ep['params'])} with no visible ownership check")
            csrf = next((c.method("validateForCsrf")[1] for c in chain if c.method("validateForCsrf")[0]), "")
            if re.search(r"return\s+true\s*;", csrf):
                self.sig(ep, "csrf-disabled", "medium" if guard else "high",
                         "validateForCsrf returns true" + (f"; possible replacement check: {guard}" if guard else "; no signature or auth check seen"))
            if re.search(r"(setUrl|_redirect|setRedirect|setPath)\(\s*[^;,]*getParam\(", allsrc):
                self.sig(ep, "open-redirect", "medium", "Redirect target comes from a request parameter")
            if ep["path"].startswith("/?") or "?" in ep["path"]:
                ep.update(probe="manual", probe_reason="front name unknown")
            elif readable and not (ep["params"] and not admin):
                ep.update(probe="admin-get" if admin else "get", probe_reason="needs --admin-path" if admin else "")
            elif readable:
                ep.update(probe="needs-params", probe_reason="takes parameters: declare it as a live endpoint with a harmless value")
            else:
                ep.update(probe="manual", probe_reason="may change state; not called automatically")

    def check_admin(self, ep, cls, chain, external, allsrc, action):
        ext = external or ""
        # Login and ACL run inside / as a plugin on Magento\Backend\App\AbstractAction.
        backend = ext.startswith("Magento\\Backend\\App\\") or "\\Adminhtml\\" in ext or ext.endswith("\\Adminhtml") \
            or ext in ("Magento\\Ui\\Controller\\Adminhtml\\AbstractAction",)
        acl = None
        for c in chain:
            m = re.search(r"const\s+(?:string\s+)?ADMIN_RESOURCE\s*=\s*([^;]+);", c.src)
            if m:
                acl = m.group(1).strip().strip("'\"")
                break
        allowed = next((c.method("_isAllowed")[1] for c in chain if c.method("_isAllowed")[0]), None)
        ep["auth"] = "admin" + (f":{acl}" if acl else "")
        always = allowed is not None and re.search(r"return\s+true\s*;", allowed) and "isAllowed(" not in allowed
        if not backend:
            ep["auth"] = "NONE" if not ext else "unknown parent"
            self.sig(ep, "admin-no-login", "critical" if not ext else "high",
                     "Admin controller does not extend Magento\\Backend\\App\\Action: admin login and ACL never run" if not ext
                     else f"Parent {ext} is outside this module: confirm it reaches Magento\\Backend\\App\\AbstractAction")
        elif always:
            self.sig(ep, "admin-acl-open", "high", "_isAllowed() always returns true: every admin role passes")
        elif allowed is None and (acl is None or acl == "Magento_Backend::admin") and ext.startswith("Magento\\Backend\\App\\"):
            self.sig(ep, "admin-no-acl", "high" if ep["writes"] else "medium", "No specific ADMIN_RESOURCE: every admin role passes")
        if action.lower() in ("forgotpassword", "resetpassword", "resetpasswordpost", "logout", "refresh") and backend:
            self.sig(ep, "admin-open-action", "critical" if always else "medium",
                     f"Action name '{action}' is in core's open-action list, so the login check is skipped; only ACL protects it")
        pub = re.search(r"\$_publicActions\s*=\s*\[([^\]]*)\]", allsrc)
        if pub and pub.group(1).strip():
            self.sig(ep, "admin-public-action", "medium", "Listed in $_publicActions: secret key is not checked")
        if ep["methods"] in (["ANY"], ["GET"]) and WRITE_CALL.search(allsrc):
            self.sig(ep, "admin-get-write", "low", "State change reachable by GET: only the secret key in the URL stops CSRF")

    def scan_scripts(self):
        for rel, src in self.php.items():
            if os.path.basename(rel) == "registration.php" or "/Setup/" in "/" + rel or rel.endswith(".phar"):
                continue
            if re.search(r"^\s*(?:(?:abstract|final|readonly)\s+)*(class|interface|trait|enum)\s+\w+", src, re.M):
                continue
            if not re.search(r"Bootstrap::create|require|\$argv|\$_(GET|POST|REQUEST)|header\s*\(|echo\b", src):
                continue
            ep = self.add(type="script", area="-", methods=["ANY"], path=rel, auth="none seen", handler="(file)", file=rel,
                          line=1, params=sorted(set(re.findall(r"\$_(?:GET|POST|REQUEST)\[\s*['\"](\w+)", src))),
                          writes=None, probe="manual", probe_reason="any request would run it")
            if re.search(r"PHP_SAPI|php_sapi_name\s*\(", src):
                self.sig(ep, "standalone-script", "low", "Standalone PHP file that checks PHP_SAPI: confirm it stops a web request")
            else:
                self.sig(ep, "standalone-script", "high", "Standalone PHP file: reachable if the docroot is the Magento root or it is copied to pub/")

    def scan_sinks(self):
        for group in (self.php, self.templates):
            for rel, src in group.items():
                # in a template only the PHP blocks count; inline JS has its own eval()
                php = php_only(src) if group is self.templates else src
                for code, base_sev, rx, base_msg in SINKS:
                    for m in rx.finditer(php):
                        sev, msg = self.weigh(code, base_sev, base_msg, rel, php, m)
                        if sev is None:
                            continue
                        if code == "sql-concat" and re.search(r"(?i)\$\w*(table|column|field|alias)\w*\W*$", m.group(0) + src[m.end():m.end() + 30].split(".")[0]):
                            self.sink(code, "medium", rel, src, m.start(), "SQL built with an interpolated identifier")
                            continue
                        self.sink(code, sev, rel, src, m.start(), msg)
                for m in SECRET.finditer(src):
                    value = m.group(4)
                    # paths and config keys look like "vendor/section/api_key"; real keys mix in digits
                    if re.search(r"\d", value) and not re.search(r"(?i)example|xxxx|your|placeholder", value):
                        self.sink("hardcoded-secret", "high", rel, src, m.start(), "Value looks like a hard-coded credential", redact=True)
                if PRIVATE_KEY.search(src):
                    self.sink("private-key", "critical", rel, src, PRIVATE_KEY.search(src).start(), "Private key in source", redact=True)
        for rel, src in self.templates.items():
            for m in re.finditer(r"<\?=\s*(?!\s*\$(?:escaper|this|block)\s*->\s*escape)(?!\s*\(?(?:int|float|bool)\)?)(.*?)\?>", src, re.S):
                expr = m.group(1).strip()
                if re.match(r"(__\(|\$\w+->(get\w*Html|getUrl|getViewFileUrl|getJsLayout|getChild\w*|toHtml|getFormKey|renderTag|getJsonConfig)|/\*|count\()", expr):
                    continue
                if LITERAL_TERNARY.match(expr):
                    continue
                if "escape" not in expr and "$" in expr:
                    self.sink("unescaped-output", "medium", rel, src, m.start(), "Template prints a value without an Escaper call")
        for area, p in self.etc_files("system.xml"):
            tree, raw = parse_xml(p, self.notes, self.rel(p))
            for f in (tree.iter("field") if tree is not None else []):
                backend = (f.findtext("backend_model") or "")
                if (f.get("type") in ("password", "obscure") or re.search(r"(secret|password|private_?key|api_?key)$", f.get("id") or "", re.I)) \
                        and "Encrypted" not in backend and f.get("type") not in ("select", "note", "button"):
                    pos = raw.find(f'id="{f.get("id")}"')
                    self.sinks.append(dict(code="secret-plaintext-config", severity="medium", file=self.rel(p),
                                           line=line_of(raw, max(pos, 0)), message="Secret setting without the Encrypted backend model",
                                           text=f.get("id")))

    @staticmethod
    def sql_parts_safe(rest):
        """True if every variable joined into the first argument is quoted, cast or a table name."""
        depth, quote, end, i = 0, None, len(rest), rest.find("(")
        while i < len(rest):
            c = rest[i]
            if quote:
                if c == "\\":
                    i += 1
                elif c == quote:
                    quote = None
            elif c in "'\"":
                quote = c
            elif c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if not quote and (depth == 0 or (c == "," and depth == 1)):
                end = i
                break
            i += 1
        arg = re.sub(r"'(?:\\.|[^'\\])*'", "''", rest[rest.find("(") + 1:end])
        joined = [m for m in re.finditer(r"\.\s*\(?\s*(?:\(int\)\s*)?\$\w|\{\$|(?<=[\w\s=`'])\$\w", arg)
                  if m.group(0)[0] in ".{" or arg.count('"', 0, m.start()) % 2]
        return bool(joined) and len(joined) == len(SAFE_SQL_PART.findall(arg))

    @staticmethod
    def weigh(code, sev, msg, rel, php, m):
        """Lower or drop a pattern hit whose own line already explains it."""
        line = php[php.rfind("\n", 0, m.start()) + 1:(php.find("\n", m.end()) + 1 or len(php) + 1) - 1]
        if code == "admin-user-write":
            if re.match(r"\s*use\s", line) and not USER_WRITE.search(php):
                return None, msg
            if not USER_WRITE.search(php):
                return "low", "Reads admin user accounts; no write call in this file"
        if code == "weak-token" and re.search(r"cache|etag|checksum|(?<![a-z])key\w*\s*=\s*(md5|sha1|crc32)", line, re.I) \
                and not re.search(r"token|secret|nonce|passw|(api|access|private|reset|secure)_?key", line, re.I):
            return None, msg
        if code == "file-write" and OPEN_MODE.search(php[m.start():m.start() + 200].split(";")[0]):
            return None, msg
        if code == "ssrf-candidate" and "/Console/" in "/" + rel:
            return "low", msg + " (command line only)"
        if code == "sql-concat" and Scanner.sql_parts_safe(php[m.start():]):
            return "low", "SQL joined only with quoted, cast or table-name parts"
        return sev, msg

    def sink(self, code, sev, rel, src, pos, msg, redact=False):
        line = line_of(src, pos)
        if any(s["code"] == code and s["file"] == rel and s["line"] == line for s in self.sinks[-50:]):
            return
        text = "(value withheld)" if redact else src.splitlines()[line - 1].strip()[:160]
        self.sinks.append(dict(code=code, severity=sev, file=rel, line=line, message=msg, text=text))

    def scan_clients(self):
        rx = [("rest", re.compile(r"['\"`](?:/?rest/(?:[\w-]+/)?)?/?(V\d+/[\w\-/:{}$.]+)")),
              ("storage-url", re.compile(r"createUrl\(\s*['\"](/[\w\-/:]+)['\"]")),
              ("route", re.compile(r"(?:getUrl|url\.build|urlBuilder\.build|_getUrl|getDirectUrl|setPath)\(\s*['\"]([\w*\-]+(?:/[\w*\-]+){0,3}/?)['\"]"))]
        for group in (self.js, self.templates, self.php):
            for rel, src in group.items():
                if rel.endswith(".min.js"):
                    continue
                for kind, r in rx:
                    for m in r.finditer(src):
                        self.client_refs.append(dict(kind=kind, ref=m.group(1), file=rel, line=line_of(src, m.start())))
                for m in re.finditer(r"https?://([a-z0-9.\-]+\.[a-z]{2,})(?::\d+)?[^\s'\"<>)]*", src, re.I):
                    host = m.group(1).lower()
                    if re.search(r"(^|\.)(w3\.org|example\.(com|org)|magento\.com|adobe\.com|opensource\.org)$", host):
                        continue
                    self.outbound.setdefault(host, f"{rel}:{line_of(src, m.start())}")

    def run(self):
        self.read_meta()
        self.load()
        self.read_di()
        self.route_map()
        self.scan_rest()
        self.scan_graphql()
        self.scan_controllers()
        self.scan_scripts()
        self.scan_sinks()
        self.scan_clients()
        seen, refs = set(), []
        for r in self.client_refs:
            if (r["kind"], r["ref"]) not in seen:
                seen.add((r["kind"], r["ref"]))
                refs.append(r)
        self.sinks.sort(key=lambda s: (SEV[s["severity"]], s["code"], s["file"], s["line"]))
        return dict(module=dict(self.meta, path=self.rel(self.root), php_files=len(self.php), templates=len(self.templates)),
                    endpoints=self.endpoints, sinks=self.sinks, client_refs=refs, commands=self.commands,
                    outbound_hosts=[dict(host=h, first_seen=f) for h, f in sorted(self.outbound.items())], notes=self.notes)


RESERVED = {"list", "print", "new", "clone", "default", "switch", "return", "delete", "empty", "echo", "exit", "include", "use"}


def find_modules(path):
    if os.path.isfile(os.path.join(path, "etc", "module.xml")):
        return [path]
    found = []
    for d, dirs, files in os.walk(path):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        if os.path.isfile(os.path.join(d, "etc", "module.xml")):
            found.append(d)
            dirs[:] = []
    return found


def module_name(path):
    tree, _ = parse_xml(os.path.join(path, "etc", "module.xml"), [], "")
    m = tree.find("module") if tree is not None else None
    return m.get("name") if m is not None else None


def to_md(result):
    out = []
    esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
    for m in result["modules"]:
        info = m["module"]
        out += [f"# Attack surface: {info.get('name')}", "",
                f"Package {info.get('package')} {info.get('version') or ''} · PHP {info.get('php')} · "
                f"{info['php_files']} PHP files · {info['templates']} templates", "",
                "Signals are leads to verify, not findings.", "", "## Endpoints", ""]
        if m["endpoints"]:
            out += ["| id | type | method | path | auth | guard seen at | params | signals | live check |", "|---|---|---|---|---|---|---|---|---|"]
            for e in sorted(m["endpoints"], key=lambda e: min([SEV[s["severity"]] for s in e["signals"]] or [9])):
                sig = ", ".join(f"{s['severity']}:{s['code']}" for s in e["signals"]) or "-"
                out.append("| " + " | ".join(esc(x) for x in (
                    e["id"], e["type"], ",".join(e["methods"]), f"`{e['path']}`", e["auth"], e.get("guard") or "-", ", ".join(e["params"]) or "-", sig, e["probe"])) + " |")
        else:
            out.append("None found.")
        flagged = [e for e in m["endpoints"] if any(SEV[s["severity"]] <= 2 for s in e["signals"])]
        if flagged:
            out += ["", "## Endpoint leads", ""]
            for e in flagged:
                for s in e["signals"]:
                    if SEV[s["severity"]] <= 2:
                        out.append(f"- **{s['severity']}** {e['id']} `{e['path']}`: {s['message']} ({e['file']}:{e['line']})")
        if m["sinks"]:
            out += ["", "## Code pattern leads", ""]
            count, shown = Counter(s["code"] for s in m["sinks"]), Counter()
            for s in m["sinks"]:
                shown[s["code"]] += 1
                if shown[s["code"]] <= 8:
                    out.append(f"- **{s['severity']}** {s['code']} {s['file']}:{s['line']}: {s['message']}. `{s['text'].replace('`', chr(39))}`")
                elif shown[s["code"]] == 9:
                    out.append(f"- {s['code']}: {count[s['code']] - 8} more in the JSON")
        for title, rows in (("Outbound hosts in code", [f"{h['host']} ({h['first_seen']})" for h in m["outbound_hosts"]]),
                            ("URLs used by JS, templates and PHP", [f"{r['kind']} `{r['ref']}` ({r['file']}:{r['line']})" for r in m["client_refs"]]),
                            ("CLI commands", m["commands"]), ("Scanner notes", m["notes"])):
            if rows:
                out += ["", f"## {title}", ""] + [f"- {r}" for r in rows[:40]]
                if len(rows) > 40:
                    out.append(f"- {len(rows) - 40} more in the JSON")
        out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--module", action="append", default=[], help="Vendor_Name; repeatable; required for a Magento root")
    ap.add_argument("--out", default="endpoints.json")
    ap.add_argument("--md", help="also write a readable summary here")
    a = ap.parse_args()
    base = os.path.abspath(a.path)
    if not os.path.isdir(base):
        sys.exit(f"not a directory: {a.path}")
    if os.path.isfile(os.path.join(base, "app", "etc", "di.xml")) and not a.module:
        sys.exit("This is a Magento root. Name the module(s) with --module Vendor_Name.")
    mods = find_modules(base)
    if a.module:
        named = {module_name(m): m for m in mods}
        missing = [m for m in a.module if m not in named]
        if missing:
            sys.exit(f"module not found: {', '.join(missing)}")
        mods = [named[m] for m in a.module]
    if not mods:
        sys.exit("no etc/module.xml under this path: not a Magento 2 module")
    result = dict(schema=1, source=base, modules=[Scanner(m, base).run() for m in mods])
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1)
    if a.md:
        with open(a.md, "w", encoding="utf-8") as fh:
            fh.write(to_md(result))
    for m in result["modules"]:
        types = Counter(e["type"] for e in m["endpoints"])
        sev = Counter(s["severity"] for e in m["endpoints"] for s in e["signals"]) + Counter(s["severity"] for s in m["sinks"])
        print(f"{m['module'].get('name')}: {dict(types)} leads={dict(sev)} notes={len(m['notes'])}")


if __name__ == "__main__":
    main()

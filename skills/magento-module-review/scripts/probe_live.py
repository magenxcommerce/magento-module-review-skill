#!/usr/bin/env python3
"""Check a module's endpoints on a live Magento store without changing it.

    probe_live.py --config live.json --endpoints endpoints.json --dry-run
    probe_live.py --config live.json --endpoints endpoints.json --authorized --out live-results.json

What it sends, and nothing else:
  * GET/HEAD to endpoints the scanner marked read-only, or that you declared
  * one GET of the anonymous REST schema, which shows how write routes are
    protected without calling them
  * GraphQL documents that select a field no schema has. GraphQL validates
    before it executes, so not even a mutation can run
  * with --documents: the GraphQL documents you supply, word for word and without
    variables. One is sent only if it declares a required variable, so it is
    refused before it runs. For stores that accept known documents only
  * a declared POST/PUT/PATCH/DELETE only with "send": true on it AND --active

It never enumerates ids, sends no attack payloads, does not follow redirects,
stays on the hosts you configured, waits between requests, and records
status, timing, headers and JSON key names, never response values.

Standard library only, Python 3.8+: copy this file anywhere that can reach
the store.
"""
import argparse
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, quote, urlsplit

UA = "module-review-probe/1.0"
BOGUS = "moduleReviewProbeNoSuchField"
MAX_BODY = 2_000_000
MAX_SCHEMA = 40_000_000
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "blocked": 4, "unknown": 5, "info": 6, "ok": 7, "absent": 8, "skipped": 9}

LEAK = [
    ("stack trace", re.compile(rb"#\d+ /[\w./\-]+\.php\(\d+\)|Stack trace:")),
    ("PHP error", re.compile(rb"(Fatal error|Warning|Notice|Parse error)</b>?:|PHP (Fatal|Warning)")),
    ("SQL error", re.compile(rb"SQLSTATE\[")),
    ("server path", re.compile(rb"(/var/www|/home/\w+|/srv|/app/code|/vendor/\w+/[\w\-]+/)[\w./\-]*\.(php|phtml)")),
]
PII_KEY = re.compile(r"(e?mail|telephone|phone|street|postcode|lastname|firstname|dob|taxvat|vat_id|passw|secret|token|api_?key|"
                     r"cc_|iban|remote_ip|customer_id|private)", re.I)


def needs_variable(doc):
    """True if this document cannot execute without variables.

    It must hold exactly one operation, and that operation must declare a
    variable of a non-null type without a default.
    """
    text = re.sub(r'"""(?:\\"""|.)*?"""|"(?:\\.|[^"\\\n])*"|#[^\n]*', " ", doc, flags=re.S)
    depth, top = 0, []
    for c in text:
        depth -= c == "}"
        if depth == 0:
            top.append(c)
        depth += c == "{"
    head = re.sub(r"\bfragment\s+\w+\s+on\s+\w+[^}]*\}", " ", "".join(top))
    # only "{" closes nothing at top level, so the variable list is all in head
    ops = re.findall(r"\b(?:query|mutation|subscription)\b(?=\s*(?:\w+\s*)?[({@])", head)
    if len(ops) != 1 or head.count("}") != 1:
        return False
    variables = re.search(r"\b(?:query|mutation)\s*\w*\s*\(([^)]*)\)", head)
    return bool(variables and re.search(r"\$\w+\s*:\s*[\[\]\w!\s]*!\s*(?=,|\$|@|$)", variables.group(1)))


class Budget(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Client:
    def __init__(self, cfg, delay, limit, timeout, ca):
        self.delay, self.limit, self.timeout, self.sent, self.last = delay, limit, timeout, 0, 0.0
        self.headers = env_headers(cfg.get("headers_env"), "top level")
        for name, value in self.headers.items():
            if name.lower() == "authorization" and not value.lower().startswith("basic "):
                sys.exit("headers_env: a token on every request would make the anonymous checks meaningless. "
                         "Put it on the declared endpoint that needs it.")
            if name.lower() == "cookie":
                sys.exit("headers_env: a session cookie on every request would make the anonymous checks meaningless.")
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def send(self, method, url, body=None, headers=None, cap=MAX_BODY, timeout=None):
        if self.sent >= self.limit:
            raise Budget()
        wait = self.delay - (time.monotonic() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.sent += 1
        h = {"User-Agent": UA, "Accept": "application/json, text/html;q=0.8, */*;q=0.5", **self.headers, **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        t0 = time.monotonic()
        try:
            try:
                resp = self.opener.open(req, timeout=timeout or self.timeout)
            except urllib.error.HTTPError as e:
                resp = e
            with resp:
                raw = resp.read(cap)
                out = dict(status=resp.status if hasattr(resp, "status") else resp.code, body=raw,
                           headers={k.lower(): v for k, v in resp.headers.items()})
        except (urllib.error.URLError, OSError, ValueError) as e:
            out = dict(status=0, body=b"", headers={}, error=str(getattr(e, "reason", e))[:200])
        self.last = time.monotonic()
        out["ms"] = int((self.last - t0) * 1000)
        return out


def env_headers(spec, where):
    out = {}
    for name, var in (spec or {}).items():
        if var not in os.environ:
            sys.exit(f"{where}: environment variable {var} (header {name}) is not set")
        out[name] = os.environ[var]
    return out


def keys_of(body):
    """JSON key names only: shows what kind of data came back, not the data."""
    try:
        doc = json.loads(body)
    except ValueError:
        return None, None
    names, todo = [], [(doc, 0)]
    while todo and len(names) < 400:
        x, depth = todo.pop()
        if isinstance(x, dict):
            names += [str(k) for k in x]
            todo += [(v, depth + 1) for v in x.values() if depth < 6]
        elif isinstance(x, list):
            todo += [(v, depth + 1) for v in x[:3]]
    return doc, sorted(set(names))


def challenge(r):
    h, b = r["headers"], r["body"][:20000]
    if "cf-mitigated" in h or b"Just a moment" in b or b"cf-chl" in b:
        return "bot challenge"
    if r["status"] == 429:
        return "rate limited"
    if r["status"] == 401 and "basic" in h.get("www-authenticate", "").lower():
        return "HTTP basic auth in front of the store"
    if r["status"] == 403 and not b.lstrip().startswith(b"{"):
        return "403 from WAF or web server"
    if r["status"] == 503 and b"aintenance" in b:
        return "maintenance mode"
    return None


def observe(r):
    """Response summary safe to keep, plus generic problems visible in it."""
    h, issues = r["headers"], []
    doc, keys = keys_of(r["body"])
    for name, rx in LEAK:
        if rx.search(r["body"]):
            issues.append(("medium", f"response contains a {name}"))
    if h.get("access-control-allow-credentials", "").lower() == "true" and h.get("access-control-allow-origin") == "https://module-review.invalid":
        issues.append(("high", "CORS reflects any origin and allows credentials"))
    if r["status"] >= 500 and not challenge(r):
        issues.append(("medium", f"server error {r['status']} on a plain request"))
    pii = [k for k in keys or [] if PII_KEY.search(k)]
    obs = dict(status=r["status"], ms=r["ms"], type=h.get("content-type", "").split(";")[0], bytes=len(r["body"]))
    if r.get("error"):
        obs["error"] = r["error"]
    if h.get("location"):
        loc = urlsplit(h["location"])
        obs["redirect"] = (loc.netloc + loc.path)[:160]
        if loc.query:
            # a reason or error code explains the redirect; anything else may be a token
            obs["redirect_query"] = {k[:40]: v if re.fullmatch(r"[a-z_]{1,24}", v) else "(withheld)"
                                     for k, v in parse_qsl(loc.query, keep_blank_values=True)[:10]}
    for k in ("cache-control", "x-magento-cache-debug", "x-cache", "cf-cache-status", "age"):
        if k in h:
            obs[k] = h[k][:120]
    if keys:
        obs["json_keys"] = keys[:40]
    return obs, issues, pii, doc


def shared_cached(r):
    cc = r["headers"].get("cache-control", "").lower()
    hit = any("hit" in r["headers"].get(k, "").lower() for k in ("x-magento-cache-debug", "x-cache", "cf-cache-status"))
    return hit or ("public" in cc and "max-age=0" not in cc) or "s-maxage" in cc


def template_url(path, params):
    """Fill :name / {name}; returns (url path, missing names)."""
    missing = []

    def sub(m):
        name = m.group(1) or m.group(2)
        if name in params:
            return quote(str(params[name]), safe="")
        missing.append(name)
        return m.group(0)
    return re.sub(r"(?<=/):(\w+)|\{(\w+)\}", sub, path), missing


class Probe:
    def __init__(self, cfg, scan, client, active, docs=None):
        self.docs = docs or {}
        self.cfg, self.scan, self.c, self.active = cfg, scan, client, active
        self.base = cfg["base_url"].rstrip("/")
        self.store = cfg.get("store_code") or "default"
        self.rest = (cfg.get("rest_url") or self.base + "/rest").rstrip("/")
        self.gql = cfg.get("graphql_url") or self.base + "/graphql"
        self.gql_path = urlsplit(self.gql).path or "/"
        self.admin = (cfg.get("admin_path") or "").strip("/")
        self.params = cfg.get("params") or {}
        self.results, self.not_found = [], None
        self.gql_ready, self.schema = None, None

    def add(self, ep_id, kind, method, path, verdict, note, obs=None, issues=(), **extra):
        worst = min([verdict] + [s for s, _ in issues], key=lambda v: ORDER[v])
        note = "; ".join([note] + [f"{s}: {m}" for s, m in issues])
        path = path.replace("/" + self.admin + "/", "/{admin}/") if self.admin else path
        self.results.append(dict(id=ep_id, kind=kind, method=method, path=path, verdict=worst, note=note, observed=obs, **extra))

    def endpoints(self):
        for m in (self.scan or {}).get("modules", []):
            many = len(self.scan["modules"]) > 1
            for e in m["endpoints"]:
                yield (f"{m['module'].get('name')}:{e['id']}" if many else e["id"]), e

    # ---- plan --------------------------------------------------------------
    def plan(self):
        rows = [("GET", self.base + "/", "reachability"), ("GET", self.base + "/module-review-<random>", "what this store answers for a missing page")]
        kinds = {e["type"] for _, e in self.endpoints()}
        if "rest" in kinds:
            rows.append(("GET", f"{self.rest}/{self.store}/schema?services=all", "routes an anonymous caller may use"))
        if "graphql" in kinds:
            rows.append(("POST", self.gql, "control document; must fail validation, else GraphQL checks stop"))
        for i, e in self.endpoints():
            if e["type"] == "graphql":
                rows.append(("POST", self.gql, f"{i} {e['methods'][0]} {e['path']}: presence, never executes"))
            else:
                url, why = self.target(e)
                rows.append(("GET", url, i) if url else ("-", e["path"], f"{i} not sent: {why}"))
        if self.docs:
            rows.append(("POST", self.gql, "unknown document: shows how this store refuses one"))
            rows.append(("POST", self.gql, "control document: must return data"))
        for d in self.docs.get("documents") or []:
            ok = needs_variable(d["query"])
            rows.append(("POST" if ok else "-", self.gql, f"document {d['name']}" + (", no variables: cannot run" if ok else " not sent: it has no required variable, so it would run")))
        for d in self.cfg.get("endpoints") or []:
            url, why = self.declared_target(d)
            rows.append((d["method"], url or d["path"], "declared" if url else f"declared, not sent: {why}"))
        return rows

    def target(self, e):
        if e["type"] == "rest":
            if e["probe"] not in ("get", "needs-params"):
                return None, e.get("probe_reason") or e["probe"]
            params = dict(self.params)
            if e["auth"] != "anonymous":
                # core authorizes before it reads parameters, so a placeholder is enough
                params = {**{p: "0" for p in e["params"]}, **params}
            path, missing = template_url(e["path"][len("/rest"):], params)
            return (None, "needs params: " + ", ".join(missing)) if missing else (f"{self.rest}/{self.store}{path}", "")
        if e["type"] == "adminhtml" and e["probe"] == "admin-get":
            return (self.base + e["path"].replace("{admin}", self.admin), "") if self.admin else (None, "no admin path given")
        if e["type"] == "frontend" and e["probe"] == "get":
            return self.base + e["path"], ""
        return None, e.get("probe_reason") or e["probe"]

    def declared_target(self, d):
        path, missing = template_url(d["path"], self.params)
        if missing:
            return None, "needs params: " + ", ".join(missing)
        if d["method"] not in ("GET", "HEAD"):
            if not d.get("send"):
                return None, f"{d['method']} needs \"send\": true on the entry"
            if not self.active:
                return None, f"{d['method']} needs --active"
        if path.startswith("/graphql"):
            return self.gql + path[len("/graphql"):], ""
        if path.startswith("/rest/"):
            rest = path[len("/rest"):]
            return self.rest + (f"/{self.store}" + rest if re.match(r"/V\d", rest) else rest), ""
        return self.base + path, ""

    # ---- run ---------------------------------------------------------------
    def run(self):
        r = self.c.send("GET", self.base + "/")
        obs, issues, _, _ = observe(r)
        if r["status"] == 0:
            self.add("-", "store", "GET", "/", "blocked", f"cannot reach the store: {r.get('error')}", obs)
            return False
        loc = urlsplit(r["headers"].get("location", ""))
        if loc.netloc and loc.netloc != urlsplit(self.base).netloc:
            self.add("-", "store", "GET", "/", "blocked", f"redirects to {loc.scheme}://{loc.netloc}; set that as base_url if it is your store", obs)
            return False
        why = challenge(r)
        self.add("-", "store", "GET", "/", "blocked" if why else "info", why or "reachable", obs, issues)
        nf = self.c.send("GET", f"{self.base}/module-review-{secrets.token_hex(6)}")
        self.not_found = dict(status=nf["status"], bytes=len(nf["body"]))
        self.add("-", "store", "GET", "/module-review-<random>", "info", "baseline for a missing page", observe(nf)[0])

        eps = list(self.endpoints())
        if any(e["type"] == "rest" for _, e in eps):
            self.load_schema()
        for i, e in eps:
            if e["type"] == "graphql":
                self.graphql(i, e)
            elif e["type"] == "rest":
                self.rest_route(i, e)
            elif e["type"] in ("frontend", "adminhtml"):
                self.page(i, e)
            else:
                self.add(i, e["type"], ",".join(e["methods"]), e["path"], "skipped", e.get("probe_reason") or "manual")
        if self.docs:
            self.documents()
        for n, d in enumerate(self.cfg.get("endpoints") or [], 1):
            self.declared(f"D{n}", d)
        return True

    def load_schema(self):
        r = self.c.send("GET", f"{self.rest}/{self.store}/schema?services=all", cap=MAX_SCHEMA, timeout=max(self.c.timeout, 90))
        path = "/rest/<store>/schema?services=all"
        obs = {k: v for k, v in observe(r)[0].items() if k != "json_keys"}
        try:
            paths = json.loads(r["body"]).get("paths")
        except (ValueError, AttributeError):
            paths = None
        if r["status"] == 200 and isinstance(paths, dict):
            self.schema = {(m.upper(), p) for p, ops in paths.items() for m in ops}
            self.add("-", "rest", "GET", path, "info", f"anonymous callers may use {len(self.schema)} REST operations store-wide", obs)
        else:
            self.add("-", "rest", "GET", path, "blocked" if challenge(r) else "info",
                     "anonymous schema not available, write routes stay unverified" + (f" ({challenge(r)})" if challenge(r) else ""), obs)

    def rest_route(self, i, e):
        verb = e["methods"][0]
        api_path = re.sub(r"(?<=/):(\w+)", r"{\1}", e["path"][len("/rest"):])
        public = None if self.schema is None else (verb, api_path) in self.schema
        risky = [s for s in e["signals"] if s["severity"] in ("critical", "high")]
        if public and e["auth"] != "anonymous":
            self.add(i, "rest", verb, e["path"], "critical",
                     f"declared as {e['auth']} but the live store offers it to anonymous callers: another module or a plugin loosened it")
        elif public and risky and verb != "GET":
            self.add(i, "rest", verb, e["path"], "high", f"open to anonymous callers on the live store; verify static lead {risky[0]['code']}")
        elif public is not None and verb != "GET":
            self.add(i, "rest", verb, e["path"], "ok" if e["auth"] != "anonymous" else "info" if public else "absent",
                     "not offered to anonymous callers" if not public else "open to anonymous callers, as declared")
        url, why = self.target(e)
        if not url:
            if verb == "GET" or public is None:
                self.add(i, "rest", verb, e["path"], "info" if public else "skipped",
                         why + ("; the live schema offers it to anonymous callers" if public else ""))
            return
        r = self.c.send("GET", url, headers={"Origin": "https://module-review.invalid"})
        obs, issues, pii, doc = observe(r)
        s, stop = r["status"], challenge(r)
        if s == 0 or stop:
            v, note = "blocked", stop or r.get("error", "no answer")
        elif s == 404 and isinstance(doc, dict) and "any route" in str(doc.get("message", "")):
            v, note = "absent", "route not registered: module disabled or another version is deployed"
        elif e["auth"] != "anonymous":
            if s in (401, 403):
                v, note = "ok", "anonymous request refused"
            elif 200 <= s < 300:
                v, note = "critical", f"declared as {e['auth']} but answers {s} without a token"
            else:
                v, note = "high", f"expected 401 without a token, got {s}: authorization may not run first"
        elif 200 <= s < 300:
            v, note = ("high", "anonymous response has personal or secret-looking keys: " + ", ".join(pii[:12])) if pii else ("info", "answers anonymous callers, as declared")
            if pii and shared_cached(r):
                issues.append(("high", "and the response is cacheable by shared caches"))
        else:
            v, note = "info", f"answered {s}"
        self.add(i, "rest", "GET", e["path"], v, note, obs, issues)

    def gql_errors(self, doc):
        r = self.c.send("POST", self.gql, body={"query": doc}, headers={"Store": self.store})
        obs, issues, _, body = observe(r)
        errors = [str(x.get("message", "")) for x in body.get("errors") or [] if isinstance(x, dict)] if isinstance(body, dict) else []
        ran = isinstance(body, dict) and body.get("data") not in (None, {}, [])
        return r, obs, issues, errors, ran

    def graphql(self, i, e):
        op, name = e["methods"][0], e["path"]
        if self.gql_ready is None:
            r, obs, issues, errors, ran = self.gql_errors("{ __typename %s }" % BOGUS)
            self.gql_ready = not ran and any(BOGUS in m for m in errors)
            note = "validates before executing" if self.gql_ready else \
                "does not report validation errors as Magento does (allow-list, proxy or WAF): GraphQL checks stopped; " \
                "if the store accepts known documents only, pass them with --documents" + \
                (f" ({challenge(r)})" if challenge(r) else "")
            if not self.gql_ready and obs.get("status") == 404:
                note = "no GraphQL at this address: pass --graphql-url if the store serves it elsewhere"
            self.add("-", "graphql", "POST", self.gql_path, "info" if self.gql_ready else "blocked", note, obs, issues)
            if self.gql_ready:
                r, obs, _, errors, ran = self.gql_errors("{ __schema { queryType { name } } }")
                self.add("-", "graphql", "POST", self.gql_path, "low" if ran else "ok",
                         "introspection is open to everyone" if ran else "introspection refused", obs)
        if not self.gql_ready:
            self.add(i, "graphql", op, name, "blocked", "GraphQL endpoint could not be checked safely")
            return
        # Outside developer mode Magento returns only the first error: one field per request.
        r, obs, _, errors, ran = self.gql_errors("%s { %s { %s } }" % (op, name, BOGUS))
        obs.pop("json_keys", None)
        if ran:
            self.gql_ready = False
            self.add(i, "graphql", op, name, "unknown", "server returned data for an invalid document: GraphQL checks stopped", obs)
        elif any(re.search(r'Cannot query field "%s"' % re.escape(name), m) for m in errors):
            self.add(i, "graphql", op, name, "absent", "field is not in the live schema", obs)
        elif any(BOGUS in m or f'"{name}"' in m for m in errors):
            risky = [s for s in e["signals"] if s["severity"] in ("critical", "high")]
            self.add(i, "graphql", op, name, "high" if risky else "info",
                     "live" + (f"; verify static lead {risky[0]['code']}" if risky else ""), obs)
        else:
            self.add(i, "graphql", op, name, "blocked" if challenge(r) else "unknown", challenge(r) or "answer not understood", obs)

    def documents(self):
        """Ask an allow-list which known documents it accepts, without running one."""
        def ask(doc):
            r, obs, issues, errors, ran = self.gql_errors(doc)
            obs.pop("json_keys", None)
            return r, obs, issues, errors, ran
        r, obs, issues, errors, ran = ask("query ModuleReviewUnknown { %s }" % BOGUS)
        refusal = (r["status"], errors[:1])
        self.add("-", "document", "POST", "unknown document", "unknown" if ran else "info",
                 f"refused with: {(errors or ['no message'])[0][:120]}", obs, issues)
        r, obs, issues, errors, ran = ask(self.docs["control"])
        self.add("-", "document", "POST", "control document", "info" if ran else "blocked",
                 "returns data" if ran else "returns no data: results below would mean nothing, documents not sent", obs, issues)
        if not ran:
            return
        for n, d in enumerate(self.docs["documents"], 1):
            i, name = f"G{n}", d["name"]
            if not needs_variable(d["query"]):
                self.add(i, "document", "POST", name, "skipped", "has no required variable, so it would run")
                continue
            r, obs, issues, errors, ran = ask(d["query"])
            first = (errors or [""])[0]
            if ran:
                self.add(i, "document", "POST", name, "unknown", "returned data without its required variable: document checks stopped", obs, issues)
                return
            if (r["status"], errors[:1]) == refusal and BOGUS not in first:
                v, note = "absent", "not accepted from anonymous callers"
            elif re.search(r"Variable .*required.* not provided", first):
                v, note = ("high" if d.get("server_only") else "info"), "accepted from anonymous callers; not run, so the login check behind it was not seen"
            elif challenge(r):
                v, note = "blocked", challenge(r)
            else:
                v, note = "unknown", f"answered: {first[:120]}"
            self.add(i, "document", "POST", name, v, note, obs, issues)

    def page(self, i, e):
        url, why = self.target(e)
        verb = ",".join(e["methods"])
        if not url:
            self.add(i, e["type"], verb, e["path"], "skipped", why)
            return
        r = self.c.send("GET", url, headers={"Origin": "https://module-review.invalid"})
        obs, issues, pii, _ = observe(r)
        s, stop, body = r["status"], challenge(r), r["body"]
        if s == 0 or (stop and not (e["type"] == "adminhtml" and s == 403)):
            v, note = "blocked", stop or r.get("error", "no answer")
        elif e["type"] == "adminhtml":
            login = b"login[username]" in body or b'id="login-form"' in body or b"ajaxExpired" in body
            if s in (301, 302, 303, 307, 401, 403) or login:
                v, note = "ok", "login required"
            elif s == 404:
                v, note = "unknown", "404: wrong admin path, module absent, or hidden"
            elif 200 <= s < 300:
                v, note = "critical", "admin action answered without a login"
            else:
                v, note = "unknown", f"answered {s}"
        elif s == 404:
            v, note = "absent", "404: route not registered, or feature disabled"
        elif s in (301, 302, 303, 307):
            v, note = "info", "redirects"
        elif 200 <= s < 300:
            same = self.not_found and s == self.not_found["status"] and abs(len(body) - self.not_found["bytes"]) < 200
            v, note = ("unknown", "looks like this store's missing-page answer") if same else ("info", "answers anonymous callers")
            if pii and not same:
                issues.append(("high", "anonymous JSON has personal or secret-looking keys: " + ", ".join(pii[:12])))
        else:
            v, note = "info", f"answered {s}"
        self.add(i, e["type"], "GET", e["path"], v, note, obs, issues)

    def declared(self, i, d):
        url, why = self.declared_target(d)
        label = d.get("name") or "declared"
        if not url:
            self.add(i, "declared", d["method"], d["path"], "skipped", f"{label}: {why}")
            return
        headers = {"Origin": "https://module-review.invalid", **env_headers(d.get("headers_env"), d["path"])}
        r = self.c.send(d["method"], url, body=d.get("json"), headers=headers)
        obs, issues, pii, _ = observe(r)
        s, stop, expect = r["status"], challenge(r), d.get("expect")
        authed = bool(d.get("headers_env"))
        expect = [expect] if isinstance(expect, int) else expect
        if expect and s in expect:
            v, note = "ok", f"{label}: {s} as expected"
        elif s == 0 or stop:
            v, note = "blocked", f"{label}: {stop or r.get('error', 'no answer')}"
        elif d.get("private") and not authed and 200 <= s < 300:
            v, note = "critical", f"{label}: private endpoint answered {s} without credentials"
        elif expect:
            v, note = "medium", f"{label}: expected {expect}, got {s}"
        else:
            v, note = "info", f"{label}: answered {s}"
        if d.get("private") and 200 <= s < 300 and shared_cached(r):
            issues.append(("critical", "private response is cacheable by shared caches"))
        if pii and not authed and not d.get("private") and 200 <= s < 300:
            issues.append(("high", "anonymous JSON has personal or secret-looking keys: " + ", ".join(pii[:12])))
        self.add(i, "declared", d["method"], d["path"], v, note, obs, issues)


def load_config(a):
    cfg = {}
    if a.config:
        with open(a.config, encoding="utf-8") as fh:
            cfg = json.load(fh)
    for key, value in (("base_url", a.url), ("store_code", a.store_code), ("rest_url", a.rest_url),
                       ("graphql_url", a.graphql_url), ("admin_path", a.admin_path or os.environ.get("MODULE_REVIEW_ADMIN_PATH"))):
        if value:
            cfg[key] = value
    cfg["params"] = {**(cfg.get("params") or {}), **dict(p.split("=", 1) for p in a.param if "=" in p)}
    declared = list(cfg.get("endpoints") or [])
    for text in a.endpoint:
        method, _, path = text.strip().rpartition(" ")
        declared.append({"method": method or "GET", "path": path})
    if not cfg.get("base_url"):
        sys.exit("no store URL: pass --url or set base_url in --config")
    for key in ("base_url", "rest_url", "graphql_url"):
        u = urlsplit(cfg.get(key) or "http://unset")
        if u.scheme not in ("http", "https") or not u.netloc:
            sys.exit(f"{key} must be an absolute http(s) URL")
        if u.username or u.password:
            sys.exit(f"{key}: no credentials in URLs; use headers_env")
    for d in declared:
        d["method"] = (d.get("method") or "GET").upper()
        if d["method"] not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            sys.exit(f"unsupported method {d['method']}")
        u = urlsplit(d.get("path") or "")
        if u.netloc and f"{u.scheme}://{u.netloc}" == cfg["base_url"].rstrip("/"):
            d["path"] = (u.path or "/") + (f"?{u.query}" if u.query else "")
        if not d.get("path", "").startswith("/") or d["path"].startswith("//"):
            sys.exit(f"endpoint must be a path on the configured store: {d.get('path')}")
    cfg["endpoints"] = declared
    return cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", help="JSON file, see references/live-checks.md")
    ap.add_argument("--url", help="store base URL")
    ap.add_argument("--endpoints", help="output of scan_endpoints.py")
    ap.add_argument("--documents", help="JSON file with known GraphQL documents, see references/live-checks.md")
    ap.add_argument("--endpoint", action="append", default=[], metavar='"GET /path"', help="extra endpoint; repeatable")
    ap.add_argument("--param", action="append", default=[], metavar="name=value", help="value for :name in paths; use test-account data")
    ap.add_argument("--store-code")
    ap.add_argument("--rest-url", help="when REST is on another host")
    ap.add_argument("--graphql-url")
    ap.add_argument("--admin-path", help="or MODULE_REVIEW_ADMIN_PATH; shown as {admin} in results")
    ap.add_argument("--dry-run", action="store_true", help="print the requests, send nothing")
    ap.add_argument("--authorized", action="store_true", help="the owner of this store agreed to these checks")
    ap.add_argument("--active", action="store_true", help='also send declared write requests that have "send": true')
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    ap.add_argument("--max-requests", type=int, default=150)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--ca-bundle", help="CA file for a store with a private certificate")
    ap.add_argument("--out", default="live-results.json")
    a = ap.parse_args()
    cfg = load_config(a)
    scan = None
    if a.endpoints:
        with open(a.endpoints, encoding="utf-8") as fh:
            scan = json.load(fh)
    docs = None
    if a.documents:
        with open(a.documents, encoding="utf-8") as fh:
            docs = json.load(fh)
        if not re.match(r"\s*(query\b|\{)", docs.get("control") or ""):
            sys.exit("--documents: \"control\" must be a query this store answers for everyone")
        if re.search(r"\bmutation\b", docs["control"]):
            sys.exit("--documents: the control document must not hold a mutation")
        if not all(d.get("name") and d.get("query") for d in docs.get("documents") or [{}]):
            sys.exit("--documents: every entry needs \"name\" and \"query\"")
    if a.dry_run:
        probe = Probe(cfg, scan, None, a.active, docs)
        rows = probe.plan()
        for method, url, why in rows:
            shown = url.replace("/" + probe.admin + "/", "/{admin}/") if probe.admin else url
            print(f"{method:6} {shown}  [{why}]")
        print(f"{sum(m != '-' for m, _, _ in rows)} requests planned, nothing sent")
        return
    if not a.authorized:
        sys.exit("Nothing sent. Run with --dry-run to see the plan; add --authorized once the store owner agrees.")
    for d in cfg["endpoints"]:
        env_headers(d.get("headers_env"), d["path"])  # fail before the first request, not halfway
    client = Client(cfg, max(a.delay, 0), a.max_requests, a.timeout, a.ca_bundle or os.environ.get("SSL_CERT_FILE"))
    probe = Probe(cfg, scan, client, a.active, docs)
    complete = True
    try:
        complete = probe.run()
    except Budget:
        complete = False
        probe.add("-", "store", "-", "-", "unknown", f"stopped at --max-requests {a.max_requests}; later endpoints were not checked")
    except KeyboardInterrupt:
        complete = False
    probe.results.sort(key=lambda r: ORDER[r["verdict"]])
    out = dict(schema=1, base_url=cfg["base_url"], environment=cfg.get("environment"), complete=complete, requests=client.sent,
               finished=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), results=probe.results)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    for r in probe.results:
        st = (r["observed"] or {}).get("status", "-")
        print(f"{r['verdict']:8} {r['id']:>5} {r['kind']:9} {r['method']:8} {r['path']}  {st}  {r['note']}")
    print(f"{client.sent} requests, {'complete' if complete else 'INCOMPLETE'}, saved to {a.out}")
    sys.exit(0 if complete else 3)


if __name__ == "__main__":
    main()

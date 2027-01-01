#!/usr/bin/env python3
"""Self-test: builds a deliberately flawed module and a fake store in memory.

    python3 test_scripts.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "namespace Acme\\Demo\\%s;\n"
FILES = {
    "registration.php": "<?php \\Magento\\Framework\\Component\\ComponentRegistrar::register('module', 'Acme_Demo', __DIR__);",
    "composer.json": '{"name": "acme/demo", "version": "1.2.3", "require": {"php": "^8.1"}}',
    "etc/module.xml": '<config><module name="Acme_Demo"/></config>',
    "etc/frontend/routes.xml": '<config><router id="standard"><route id="demo" frontName="demo"><module name="Acme_Demo"/></route></router></config>',
    "etc/adminhtml/routes.xml": '<config><router id="admin"><route id="demo" frontName="demo"><module name="Acme_Demo"/></route></router></config>',
    "etc/di.xml": '<config><preference for="Acme\\Demo\\Api\\OrderInterface" type="Acme\\Demo\\Model\\Order"/></config>',
    "etc/webapi.xml": """<routes>
 <!-- <route url="/V1/demo/commented" method="GET"/> -->
 <route url="/V1/demo/order/:orderId" method="DELETE"><service class="Acme\\Demo\\Api\\OrderInterface" method="remove"/><resources><resource ref="anonymous"/></resources></route>
 <route url="/V1/demo/order/:orderId" method="GET"><service class="Acme\\Demo\\Api\\OrderInterface" method="get"/><resources><resource ref="anonymous"/></resources></route>
 <route url="/V1/demo/report" method="GET"><service class="Acme\\Demo\\Api\\OrderInterface" method="getReport"/><resources><resource ref="Acme_Demo::report"/></resources></route>
 <route url="/V1/demo/safe" method="GET"><service class="Acme\\Demo\\Api\\OrderInterface" method="getSafe"/><resources><resource ref="Acme_Demo::report"/></resources></route>
 <route url="/V1/demo/sync" method="POST"><service class="Acme\\Demo\\Api\\OrderInterface" method="sync"/><resources><resource ref="Acme_Demo::sync"/></resources></route>
</routes>""",
    "etc/schema.graphqls": '''type Query {
  demoOrder(
    "the id: String of the order"
    orderId: Int! @doc(description: "a (nested) thing")
  ): DemoOrder @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Order") @doc(description: "One { order }")
  demoGone: String @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Order")
}
type Mutation { demoCancel(orderId: Int!): Boolean @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Cancel") }
type DemoOrder { id: Int }
type Customer {
  "the customer's note"
  demo_note: String @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Note")
}''',
    "etc/noise/schema.graphqls": '''type Query { demoTop(category_id: Int, pageSize: Int): String @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Top") }
type Mutation {
  demoClose(id: Int!): Boolean @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Close")
  demoFar(id: Int!): Boolean @resolver(class: "Acme\\\\Demo\\\\Model\\\\Resolver\\\\Far")
}''',
    "Model/Resolver/Note.php": "<?php\n" + NS % "Model\\Resolver" + "class Note { public function resolve() { return ''; } }",
    "Model/Resolver/Top.php": "<?php\n" + NS % "Model\\Resolver" + "use Magento\\Framework\\GraphQl\\Exception\\GraphQlAuthorizationException;\nclass Top { public function resolve() { return ''; } }",
    "Model/Resolver/Close.php": "<?php\n" + NS % "Model\\Resolver" + "class Close { use OwnerTrait; public function resolve() { $this->owner($c)->delete(); } }",
    "Model/Resolver/OwnerTrait.php": "<?php\n" + NS % "Model\\Resolver" + "trait OwnerTrait { private function owner($c) { if (!$c->getExtensionAttributes()->getIsCustomer()) { throw new \\Exception(); } } }",
    "Model/Resolver/Far.php": "<?php\n" + NS % "Model\\Resolver" + "class Far { public function __construct(private Step $step) {} public function resolve() { $this->step->delete(); } }",
    "Model/Resolver/Step.php": "<?php\n" + NS % "Model\\Resolver" + "class Step { public function __construct(private Guard $guard) {} }",
    "Model/Resolver/Guard.php": "<?php\n" + NS % "Model\\Resolver" + "class Guard { public function check($a) { return $this->auth->isAllowed('x'); } }",
    "Model/Harmless.php": "<?php\n" + NS % "Model" + "use Magento\\User\\Model\\User;\nclass Harmless {\n public function a($id) { $row = $this->require($id); }\n"
                          " public function b($p) { $h = fopen($p, 'rb'); }\n public function c($s) { $key = md5($s); $cacheKey = sha1($s); }\n"
                          " public function d($c, $t) { return $c->fetchOne('SELECT a FROM ' . $c->quoteIdentifier($t) . ' WHERE b = ?', [$t]); }\n"
                          " public function e() { $x = [$_GET, $_POST, $_COOKIE]; }\n}",
    "Model/Harmful.php": "<?php\n" + NS % "Model" + "use Magento\\User\\Model\\UserFactory;\nclass Harmful {\n public function a($p) { require $p; }\n public function b($p) { $h = fopen($p, 'wb'); }\n"
                         " public function c($s) { $token = md5($s); $apiKey = md5($s); }\n public function d($c, $t, $id) { return $c->fetchOne('SELECT a FROM ' . $c->quoteIdentifier($t) . ' WHERE b = ' . $id); }\n"
                         " public function e() { $this->userFactory->create()->setRoleId(1)->save(); }\n}",
    "bin/tool.php": "#!/usr/bin/env php\n<?php if (PHP_SAPI !== 'cli') { exit(1); } require $argv[1];",
    "Model/Order.php": "<?php\n" + NS % "Model" + "class Order implements \\Acme\\Demo\\Api\\OrderInterface {\n public function remove($id) { $this->repo->delete($id); }\n"
                       " public function get($id) {}\n public function getReport() {}\n public function getSafe() {}\n public function sync() { $this->res->query(\"DELETE FROM t WHERE id = $id\"); }\n}",
    "Model/Resolver/Order.php": "<?php\n" + NS % "Model\\Resolver" + "class Order { public function resolve() { return []; } }",
    "Model/Resolver/Cancel.php": "<?php\n" + NS % "Model\\Resolver" + "// getIsCustomer is only mentioned in this comment\nclass Cancel { public function resolve() { $o->cancel(); } }",
    "Controller/Index/Index.php": "<?php\n" + NS % "Controller\\Index" + "use Magento\\Framework\\App\\Action\\HttpGetActionInterface;\nclass Index implements HttpGetActionInterface { public function execute() {} }",
    "Controller/Order/Delete.php": "<?php\n" + NS % "Controller\\Order" + "class Delete extends \\Magento\\Framework\\App\\Action\\Action implements \\Magento\\Framework\\App\\CsrfAwareActionInterface {\n"
                                   " public function execute() { $this->repo->delete($this->getRequest()->getParam('order_id')); }\n"
                                   " public function validateForCsrf($r): ?bool { return true; }\n public function createCsrfValidationException($r): ?X { return null; }\n}",
    "Controller/Adminhtml/Report/View.php": "<?php\n" + NS % "Controller\\Adminhtml\\Report" + "class View implements \\Magento\\Framework\\App\\ActionInterface { public function execute() {} }",
    "Controller/Adminhtml/Report/Index.php": "<?php\n" + NS % "Controller\\Adminhtml\\Report" + "class Index extends \\Acme\\Demo\\Controller\\Adminhtml\\Base { public function execute() {} }",
    "Controller/Adminhtml/Base.php": "<?php\n" + NS % "Controller\\Adminhtml" + "use Magento\\Backend\\App\\Action;\nabstract class Base extends Action { const ADMIN_RESOURCE = 'Acme_Demo::report'; }",
    "Controller/Order/Remove.php": "<?php\n" + NS % "Controller\\Order" + "class Remove extends \\Magento\\Framework\\App\\Action\\Action { public function execute() {\n"
                                   " $o = $this->load($this->getRequest()->getParam('order_id')); if ((int) $o->getCustomerId() !== $id) { return; } $o->delete(); } }",
    "view/frontend/templates/a.phtml": "<p>Don't</p><script>eval('1')</script><?= $block->getName() ?><?= $escaper->escapeHtml($x) ?>",
    "view/frontend/web/js/a.js": "$.get(urlBuilder.build('demo/order/delete'));",
}


class Store(BaseHTTPRequestHandler):
    """Behaves like Magento in production mode: first GraphQL error only."""
    log = []
    executed = []

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="application/json", **headers):
        raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.log.append((self.command, self.path))
        p = self.path
        if p == "/":
            return self.reply(200, "<html>home</html>", "text/html")
        if p.startswith("/rest/default/schema"):
            return self.reply(200, {"paths": {"/V1/demo/order/{orderId}": {"get": {}, "delete": {}}, "/V1/demo/sync": {"post": {}}}})
        if p == "/rest/default/V1/demo/report":
            return self.reply(200, [{"customer_email": "jane@example.com"}])
        if p == "/rest/default/V1/demo/safe":
            return self.reply(401, {"message": "The consumer isn't authorized to access %resources."})
        if p == "/rest/default/V1/demo/order/7":
            return self.reply(200, {"email": "jane@example.com"}, Cache_Control="public, s-maxage=60")
        if p == "/demo/index/index":
            return self.reply(200, "x" * 5000 + " SQLSTATE[42S02]", "text/html")
        if p == "/go":
            return self.reply(302, "", "text/html", Location=f"/login?reason=unauthenticated&token=abc123")
        if p == "/secretadmin/demo/report/view":
            return self.reply(200, "<html>report</html>", "text/html")
        if p == "/secretadmin/demo/report/index":
            return self.reply(200, '<form id="login-form">', "text/html")
        return self.reply(404, "<html>nope</html>", "text/html")

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["query"]
        if self.path == "/elsewhere":
            return self.reply(404, {})
        self.log.append(("POST", q))
        if self.path == "/listed":
            # an allow-list in front of GraphQL: known documents only
            if "listed" not in q:
                return self.reply(403, {"errors": [{"message": "Operation not allowed"}]})
            if "!" in q:
                return self.reply(200, {"errors": [{"message": 'Variable "$id" of required type "ID!" was not provided.'}]})
            self.executed.append(q)
            return self.reply(200, {"data": {"listedShop": {"email": "jane@example.com"}}})
        fields = [f for f in re.findall(r"\w+", q) if f not in ("mutation", "query")]
        if "demoGone" in fields:
            return self.reply(200, {"errors": [{"message": 'Cannot query field "demoGone" on type "Query".'}]})
        if "moduleReviewProbeNoSuchField" in fields:
            if "demoOrder" in fields:
                return self.reply(200, {"errors": [{"message": 'Field "demoOrder" argument "orderId" of type "Int!" is required but not provided.'}]})
            return self.reply(200, {"errors": [{"message": 'Cannot query field "moduleReviewProbeNoSuchField" on type "X".'}]})
        self.executed.append(q)
        return self.reply(200, {"data": {"__schema": {}}})

    do_DELETE = do_PUT = do_HEAD = do_GET


class ScriptsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = cls.tmp.name
        cls.mod = os.path.join(cls.dir, "Demo")
        for name, text in FILES.items():
            path = os.path.join(cls.mod, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        cls.scan_file = os.path.join(cls.dir, "endpoints.json")
        subprocess.run([sys.executable, os.path.join(HERE, "scan_endpoints.py"), cls.mod, "--out", cls.scan_file,
                        "--md", os.path.join(cls.dir, "surface.md")], check=True, capture_output=True)
        with open(cls.scan_file) as fh:
            cls.scan = json.load(fh)["modules"][0]
        cls.ep = {(e["type"], e["methods"][0], e["path"]): e for e in cls.scan["endpoints"]}
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Store)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        Store.log.clear()
        Store.executed.clear()

    def codes(self, *key):
        return {s["code"]: s["severity"] for s in self.ep[key]["signals"]}

    def probe(self, *args, ok=0):
        out = os.path.join(self.dir, "live.json")
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        p = subprocess.run([sys.executable, os.path.join(HERE, "probe_live.py"), "--url", self.url, "--endpoints", self.scan_file,
                            "--delay", "0", "--out", out, *args], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, ok, p.stdout + p.stderr)
        if "--authorized" not in args:
            return p.stdout + p.stderr
        with open(out) as fh:
            self.raw = fh.read()
        return {(r["method"], r["path"]): r for r in json.loads(self.raw)["results"]}

    def test_scan_surface(self):
        self.assertEqual(len([e for e in self.scan["endpoints"] if e["type"] == "rest"]), 5)
        self.assertEqual(self.ep["graphql", "query", "demoOrder"]["params"], ["orderId"])
        self.assertEqual(self.ep["adminhtml", "ANY", "/{admin}/demo/report/index"]["auth"], "admin:Acme_Demo::report")

    def test_scan_signals(self):
        self.assertEqual(self.codes("rest", "DELETE", "/rest/V1/demo/order/:orderId")["anon-rest-write"], "critical")
        self.assertEqual(self.codes("adminhtml", "ANY", "/{admin}/demo/report/view")["admin-no-login"], "critical")
        self.assertEqual(self.codes("adminhtml", "ANY", "/{admin}/demo/report/index"), {})
        self.assertIn("gql-mutation-no-auth", self.codes("graphql", "mutation", "demoCancel"))
        delete = self.codes("frontend", "ANY", "/demo/order/delete")
        self.assertTrue({"csrf-disabled", "get-state-change", "object-param-no-auth"} <= set(delete))
        self.assertNotIn("object-param-no-auth", self.codes("frontend", "ANY", "/demo/order/remove"))
        sinks = [s["code"] for s in self.scan["sinks"]]
        self.assertEqual(sinks.count("unescaped-output"), 1)
        by_file = lambda f: {(s["code"], s["severity"]) for s in self.scan["sinks"] if s["file"].endswith(f)}
        self.assertEqual(by_file("Harmless.php"), {("sql-concat", "low"), ("superglobal", "high")})
        self.assertEqual(sinks.count("superglobal"), 1)
        self.assertEqual(by_file("Harmful.php"), {("dynamic-include", "high"), ("file-write", "medium"), ("weak-token", "medium"),
                                                  ("sql-concat", "high"), ("admin-user-write", "high")})
        self.assertEqual(self.codes("script", "ANY", "bin/tool.php"), {"standalone-script": "low"})
        self.assertIn("sql-concat", sinks)
        self.assertNotIn("code-exec", sinks)

    def test_scan_guards(self):
        self.assertEqual(self.codes("graphql", "mutation", "demoClose"), {})
        self.assertIn("OwnerTrait.php", self.ep["graphql", "mutation", "demoClose"]["guard"])
        self.assertEqual(self.codes("graphql", "mutation", "demoFar"), {"gql-mutation-no-auth": "medium"})
        self.assertEqual(self.codes("graphql", "query", "demoTop"), {"gql-object-no-auth": "low"})
        self.assertEqual(self.ep["graphql-field", "field", "Customer.demo_note"]["auth"], "parent decides")
        with open(os.path.join(self.dir, "surface.md")) as fh:
            self.assertRegex(fh.read(), r"`demoClose` \| guarded \| getIsCustomer \([\w/]*OwnerTrait\.php:\d+\)")

    def test_known_documents(self):
        path = os.path.join(self.dir, "documents.json")
        with open(path, "w") as fh:
            json.dump({"control": "query { listedShop { name } }", "documents": [
                {"name": "open", "query": "mutation A($id: ID!) { listedCancel(id: $id) }"},
                {"name": "server", "query": "query B($id: ID!) { listedFile(id: $id) }", "server_only": True},
                {"name": "closed", "query": "query C($id: ID!) { other(id: $id) }"},
                {"name": "runs", "query": "mutation D($id: ID) { listedDelete(id: $id) }"},
                {"name": "two", "query": "query E($id: ID!) { listedA(id: $id) } mutation F { listedB }"}]}, fh)
        r = self.probe("--authorized", "--graphql-url", self.url + "/listed", "--documents", path)
        verdict = {k[1]: v["verdict"] for k, v in r.items() if v["kind"] == "document"}
        self.assertEqual(verdict, {"unknown document": "info", "control document": "info", "open": "info", "server": "high",
                                   "closed": "absent", "runs": "skipped", "two": "skipped"})
        self.assertEqual(Store.executed, ["query { listedShop { name } }"])
        self.assertNotIn("jane@example.com", self.raw)

    def test_redirect_query(self):
        r = self.probe("--authorized", "--endpoint", "GET /go")
        self.assertEqual(r["GET", "/go"]["observed"]["redirect_query"], {"reason": "unauthenticated", "token": "(withheld)"})

    def test_check_refs(self):
        report = os.path.join(self.dir, "REVIEW.md")

        def run(text):
            with open(report, "w") as fh:
                fh.write(text)
            return subprocess.run([sys.executable, os.path.join(HERE, "check_refs.py"), report, self.mod], capture_output=True, text=True)
        good = run("Model/Harmful.php:5 and Demo/Model/Harmful.php:4")
        self.assertEqual(good.returncode, 0, good.stdout)
        self.assertIn("require $p;", good.stdout)
        bad = run("Model/Harmful.php:500 and Model/Nope.php:1")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("2 dead", bad.stdout)

    def test_nothing_sent_without_consent(self):
        self.assertIn("Nothing sent", self.probe(ok=1))
        plan = self.probe("--dry-run", "--admin-path", "secretadmin")
        self.assertNotIn("secretadmin", plan)
        self.assertEqual(Store.log, [])

    def test_live(self):
        r = self.probe("--authorized", "--admin-path", "secretadmin", "--param", "orderId=7",
                       "--endpoint", "GET /nope", "--endpoint", "DELETE /rest/V1/demo/order/1")
        verdict = {k: v["verdict"] for k, v in r.items()}
        self.assertEqual(verdict["GET", "/rest/V1/demo/report"], "critical")
        self.assertEqual(verdict["GET", "/rest/V1/demo/safe"], "ok")
        self.assertEqual(verdict["POST", "/rest/V1/demo/sync"], "critical")
        self.assertEqual(verdict["DELETE", "/rest/V1/demo/order/:orderId"], "high")
        self.assertEqual(verdict["GET", "/rest/V1/demo/order/:orderId"], "high")
        self.assertEqual(verdict["query", "demoGone"], "absent")
        self.assertEqual(verdict["mutation", "demoCancel"], "high")
        self.assertEqual(verdict["GET", "/{admin}/demo/report/view"], "critical")
        self.assertEqual(verdict["GET", "/{admin}/demo/report/index"], "ok")
        self.assertIn("SQL error", r["GET", "/demo/index/index"]["note"])
        self.assertEqual(verdict["DELETE", "/rest/V1/demo/order/1"], "skipped")
        # safety: no write verb, no state-changing URL, no executed document except introspection
        self.assertEqual({m for m, _ in Store.log}, {"GET", "POST"})
        self.assertFalse([p for _, p in Store.log if "delete" in p])
        self.assertEqual(len(Store.executed), 1)
        self.assertIn("__schema", Store.executed[0])
        # privacy: no response values, no admin path, no supplied ids
        self.assertNotIn("jane@example.com", self.raw)
        self.assertNotIn("secretadmin", self.raw)

    def test_graphql_missing_at_address(self):
        r = self.probe("--authorized", "--graphql-url", self.url + "/elsewhere")
        self.assertIn("--graphql-url", r["POST", "/elsewhere"]["note"])
        self.assertEqual(r["mutation", "demoCancel"]["verdict"], "blocked")
        self.assertEqual(Store.executed, [])

    def test_budget_is_reported(self):
        self.probe("--authorized", "--max-requests", "3", ok=3)
        self.assertEqual(len(Store.log), 3)
        self.assertFalse(json.loads(self.raw)["complete"])


if __name__ == "__main__":
    unittest.main()

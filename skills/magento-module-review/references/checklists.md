# Lens checklists (Magento 2.4.x, any module)

Paste the section a hunter needs plus the matching rows of "By module type".
These say where to look; they are not a list to tick through.

1. [Correctness](#correctness)
2. [Performance](#performance)
3. [Security](#security)
4. [Upkeep: compatibility and dead code](#upkeep-compatibility-and-dead-code)
5. [By module type](#by-module-type)

## Correctness

- **Promise**: behaviour differs from docs, config labels or changelog; a
  setting that has no effect, or whose default differs from its label.
- **Plugins**: `around` that skips `$proceed` or drops arguments; `before`
  returning a non-array; `after` ignoring null; plugin on a concrete class while
  callers use the interface; plugin on a `final`, private or static method
  (never fires); wrong area `di.xml`.
- **Preferences**: replaces a core class to change one method, and so conflicts
  with other extensions; signature behind the installed core version.
- **Observers**: event exists and fires in that area; `save()` inside a
  `*_save_after` observer recurses; exception inside order placement.
- **Scope**: config read without store id; store id `0` in admin and cron;
  website-level price or stock; emulation not stopped after an exception.
- **Concurrency**: read-modify-write without an atomic update or lock;
  check-then-insert without a unique key; overlapping crons; duplicate
  webhooks or double clicks creating two orders, invoices or refunds.
- **Transactions**: partial state after an exception; external API call inside
  a DB transaction; mail sent before commit.
- **Install and upgrade**: patches re-runnable, dependencies declared,
  `db_schema_whitelist.json` matches; a schema change that drops data;
  uninstall leaves attributes that point to missing classes and break the
  product or customer page.
- **Time and money**: server time vs store time zone; base vs order currency;
  float comparison; tax and discount rounding; partial invoice and refund.
- **Nulls**: guest order without customer id, virtual cart without shipping
  address, deleted product, missing translation, empty collection.
- **Disabled state**: with the feature off, stock behaviour is fully back.

## Performance

- Queries, repository loads or config reads in loops; per-item queries in
  GraphQL resolvers instead of `BatchResolverInterface`.
- Collections with no page size; whole entities loaded to read one column.
- Work on every request: heavy constructors, observers on
  `controller_action_predispatch`, `layout_*`, `*_load_after`, plugins on
  product price, `collectTotals`, URL or config reads, before checking the flag.
- **Full page cache**: `cacheable="false"` in layout switches caching off for the
  whole page; session or customer data read in a cacheable block; missing
  `IdentityInterface` so pages go stale; flushing all cache on save.
- `sections.xml` that invalidates every section on common actions.
- Synchronous calls to outside APIs in page render or checkout: no timeout, no
  fallback when the service is down.
- Missing index for the actual WHERE or ORDER; long locks on `quote`,
  `sales_order`, stock tables.
- Cron: full scans each run, no batches, no cleanup of own log tables, heavy
  job in the `default` group.
- Storefront: large JS on all pages, unneeded RequireJS or jQuery on Hyvä.

## Security

Start from the endpoint table: for each one ask **who can call it, whose data
does it touch, what stops the wrong caller**.

- **Admin controllers**: login, ACL and secret-key checks hang on
  `Magento\Backend\App\AbstractAction` (login is a plugin on it). An action under
  `Controller/Adminhtml` that only implements `ActionInterface` or
  `Http*ActionInterface` runs with **no login at all**. Also: no own
  `ADMIN_RESOURCE` (falls back to `Magento_Backend::admin`, which every role
  has), `_isAllowed()` returning true, `$_publicActions`, and an action named
  `refresh`, `logout`, `forgotpassword`, `resetpassword` or `resetpasswordpost`,
  which core's login plugin lets through.
- **REST**: `anonymous` on a route that writes or takes an object id; `self`
  without a forced `%customer_id%` / `%cart_id%` and no owner check in the
  service; a route that repeats a core URL and method and so replaces its
  service (last matching route wins); data interfaces exposing internal fields.
  Several resources on a route are all required. Every route is also SOAP.
- **GraphQL**: resolver without
  `$context->getExtensionAttributes()->getIsCustomer()` or an ownership check;
  `@cache` on customer data; admin config or stock data exposed as fields.
- **Storefront controllers**: no `Http*ActionInterface` means GET works, and GET
  has no form-key check; AJAX requests also skip it in core's `CsrfValidator`;
  `validateForCsrf()` returning true needs a real replacement such as a
  signature; a plugin on `CsrfValidator` must match its own route by route or action
  name: matching a substring of the full URL lets `?x=that/path` switch CSRF
  checks off for any page.
- **Object references**: order id, quote id, email, hash, file name from the
  request used without comparing the owner. Hashes: how made, how long valid.
- **Payment and webhooks**: signature checked over the raw body with
  `hash_equals`, refuses when the secret is empty; amount and currency compared
  with the order; status fetched from the provider, not taken from the request;
  replay harmless.
- **Injection**: SQL by concatenation, sort direction or column from the
  request; `unserialize`; template directives (`{{…}}`) filtered from user input;
  file path or `include` from input; shell commands; XML with entities; CSV
  formulas in exports.
- **Output**: templates, admin grids, JSON inside `<script>`, email and PDF
  escape with the right `Escaper` method. Stored XSS in admin from storefront
  input is high at least.
- **Files**: upload extension allow-list, generated names, no executable or SVG;
  exports, logs, invoices or feeds written under `pub/` with guessable names.
- **Requests out**: URL or host from the request (SSRF); TLS checks off; customer
  data or credentials sent to a vendor host without need.
- **Secrets**: hard-coded keys; `obscure`/`password` fields without the
  `Encrypted` backend model; tokens or card data in logs.
- **Supply chain, for third-party modules**: `eval`, obfuscation, encoded files,
  bundled phar or old libraries, code creating admin users or integrations,
  remote code or JS loaded at run time, licence checks that phone home or can
  switch the store off, composer scripts or plugins. Compare the package with
  the vendor's public release where there is one.
- **Abuse**: mail sending, coupon, gift card, login and lookup endpoints without
  a rate limit or captcha.

## Upkeep: compatibility and dead code

- `composer.json` constraints against the installed Magento and PHP; modules
  used but not in `require` or `<sequence>`, and the reverse.
- PHP 8.x: dynamic properties, null passed to string functions, implicit
  nullable parameters, constructor signature behind the parent class.
- Classes, methods or events removed or deprecated in the target version;
  `InstallSchema`/`UpgradeSchema` scripts; Zend Framework 1 classes;
  jQuery and Knockout code removed or changed in the target version.
- `ObjectManager` in code, core classes copied into the module, theme templates
  overridden wholesale (they miss core security fixes).
- Checkout: Luma-only JS on a store without the Luma checkout has no effect; is there a
  compatibility module or a GraphQL surface?
- CSP: external scripts and inline JS missing from `csp_whitelist.xml` or a
  nonce; checkout pages enforce CSP in recent versions.
- Privacy: tables holding personal data without deletion or anonymising.
- Tests present, and whether they test anything.

**Dead code.** Only when *all* of these find nothing, in the module and in other
modules of the store:

```bash
grep -rnF 'Vendor\Module\Model\Foo' .   # PHP, di, events, crontab, webapi, graphqls, ui_component, layout
grep -rnF 'Vendor\\Module\\Model\\Foo' . # escaped form in graphqls, JSON and strings
grep -rnE 'Foo(Factory|\\Proxy|Interface)' .
grep -rn 'virtualType' etc | grep -F Foo
grep -rnF 'path/to/template.phtml' .    # templates, layouts, JS component names
```

Also config fields never read, `db_schema.xml` columns never used, observers for
events that do not exist. `Api/` classes may have outside users: mark them
`possibly external`. In a vendor's module, dead code is worth a line only if it
is reachable or large: the user cannot delete it anyway.

## By module type

Add the rows that fit the module.

| Type | Extra questions |
|---|---|
| Payment | capture, void, partial refund, currency, failed 3DS return, late webhook after cancel, order and quote state when the customer closes the tab |
| Shipping, tax | API down or slow at checkout, empty address, multi-package weight, cached rates across addresses, zero-price fallback |
| Checkout, totals | total collector idempotent on repeated `collectTotals`, order of collectors, invoice and creditmemo counterparts, guest, multishipping, virtual |
| Catalog, search, price | indexers and mview, price in all product types, layered navigation, cache tags, MSI salable quantity |
| Import, export, ERP sync | batch size, resume after failure, duplicate runs, CSV formulas, file location, partial rows, credentials |
| Customer, B2B, GDPR | IDOR, company and shared-catalog limits, deletion and export complete |
| CMS, blog, forms, reviews | stored XSS into admin and storefront, uploads, spam, template directives in content |
| Admin tools, SMTP, cron, logs | ACL per action, secrets shown in grids or logs, log growth, sends real mail from staging |
| Frontend, theme, Hyvä | escaping, CSP, FPC, Core Web Vitals, third-party scripts |
| GraphQL | batch resolvers, cache identities, authorization per field, query cost |

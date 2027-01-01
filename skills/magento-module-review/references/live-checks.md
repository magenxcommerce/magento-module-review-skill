# Live store checks

1. [Permission and limits](#1--permission-and-limits)
2. [Defining the shop and endpoints](#2--defining-the-shop-and-endpoints)
3. [Reading results](#3--reading-results)
4. [Checks the script leaves to recipes](#4--checks-the-script-leaves-to-recipes)
5. [Containment for a live critical](#5--containment-for-a-live-critical)

## 1 · Permission and limits

The target is somebody's trading store. Before sending anything:

- The user must own or be allowed to test it. If they have not said so, ask
  once; without a yes, stay with the static review.
- Prefer staging when it runs the same module version. Offer it, do not insist:
  the read-only checks are designed for production.
- Show the `--dry-run` list. It is the exact set of requests.

What the script guarantees: GET/HEAD only, except GraphQL documents that cannot
validate or that lack a required variable; no redirects followed; only the configured hosts; one request per
second and 150 in total by default; values from responses are never stored, only
status, timing, headers and JSON key names. Each GraphQL check leaves one
validation error in the store's log. Keep to the same limits if you add a
request by hand: no attack payloads, no guessing ids, no load, no login
attempts, no getting around a WAF.

Storefront controllers are requested only when their name and code look
read-only, because a Magento GET controller can still change state. The rest
are listed as `skipped` with the reason.

## 2 · Defining the shop and endpoints

For one or two endpoints, use flags: `--url`, repeated `--endpoint "GET
/path"`, `--param name=value`. For more, write `live.json` in the work dir:

```json
{
  "base_url": "https://shop.example.com",
  "environment": "production",
  "store_code": "default",
  "rest_url": null,
  "graphql_url": null,
  "admin_path": null,
  "headers_env": {"Authorization": "STAGING_BASIC_AUTH"},
  "params": {"cartId": "masked id of a test cart"},
  "endpoints": [
    {"name": "order lookup", "method": "GET", "path": "/orders/track?id=TEST-1", "private": true, "expect": [401, 403]},
    {"name": "feed", "method": "GET", "path": "/media/feeds/google.xml", "expect": 200},
    {"name": "webhook unsigned", "method": "POST", "path": "/acme/webhook", "json": {}, "expect": [400, 401, 403], "send": true}
  ]
}
```

| Field | Meaning |
|---|---|
| `rest_url`, `graphql_url` | when they are on another host than the storefront. Test that host too: an allow-list on the storefront does not protect a reachable backend |
| `admin_path` | or env `MODULE_REVIEW_ADMIN_PATH`; appears as `{admin}` in output |
| `headers_env` | header → **name** of an environment variable, so no secret lands in a file or command. Top level is for staging basic auth only; a token belongs on one endpoint |
| `params` | fills `:name` in scanned and declared paths. Test-account data only |
| `private` | must not answer anonymously; a 2xx is `critical` |
| `expect` | status or list; anything else is `medium` |
| `send` | needed, with `--active`, for a declared write request. The script sends it as written, so the user must confirm that exact request and its effect |

### A store that accepts known GraphQL documents only

Some storefronts put an allow-list (persisted queries) in front of GraphQL. The
normal check then reads `blocked`, because its own documents are refused too. If
you have the storefront's source, copy its exact documents into a file and pass
`--documents documents.json`:

```json
{
  "control": "query GetStoreConfig { storeConfig { store_name } }",
  "documents": [
    {"name": "cancel order", "query": "mutation CancelOrder($id: ID!) { … }"},
    {"name": "file by id", "query": "query FileById($id: ID!) { … }", "server_only": true}
  ]
}
```

- Each document must match the storefront's word for word, fragments included.
- It is sent without variables. GraphQL refuses a missing required variable
  before it runs anything, so a document without one is not sent.
- `control` is a harmless public query of the same storefront. If it returns no
  data, the rest means nothing and is not sent.
- `server_only` marks a document that only the storefront's server should use:
  accepted from outside is `high`.
- "Accepted" proves the document is public, not that its login check is missing.
- This tests the allow-list, not Magento behind it. If Magento has an address of
  its own, check that one too.

`--endpoints` takes the scanner output. Without it only declared endpoints are
checked, so a shop can be checked with no source at hand.

If the host is unreachable from here (network policy, VPN, allow-list), say
which host, and give the user the command: `probe_live.py` is one file with no
dependencies and `endpoints.json` holds no secrets.

## 3 · Reading results

| Verdict | Meaning |
|---|---|
| `critical` | a protected route, admin action or `private` endpoint answered without credentials, or the store offers an ACL-protected write route to anonymous callers |
| `high` | personal or secret-looking keys in an anonymous answer; or the endpoint is live **and** has a high static lead. The second is reachability, not proof: the code finding still needs the critic |
| `medium` | stack trace, SQL error, server path, 5xx, unexpected status |
| `ok` | refused as it should be |
| `absent` | not on this store: disabled module, other version, other store view. Check the version before concluding |
| `blocked` | WAF, rate limit, basic auth, maintenance. Says nothing about the module |
| `unknown`, `skipped` | not checked; carry the reason into the report |

Facts behind the checks, from core source:

- REST authorizes before it reads parameters, so an ACL or `self` route must
  answer 401 to any anonymous request, whatever the id.
- `/rest/<store>/schema?services=all` lists only operations the caller may use.
  Fetched anonymously it is the store's true list of public REST routes, write
  routes included, with other modules' overrides applied.
- GraphQL validates the whole document before executing. Outside developer mode
  only the first error is returned, hence one request per field.
- A redirect is recorded with its parameter names. Values are kept only when they
  are plain words, such as `reason=unauthenticated`.
- An exit code of 3 or `"complete": false` means endpoints were left unchecked.

## 4 · Checks the script leaves to recipes

Write these for staging, with two test accounts, in the report:

- **IDOR**: account A requests B's order, cart, address, file by id and by
  neighbouring increment id. Expected: 403/404, same answer as a missing id.
- **Webhook or callback**: replay without signature, with a wrong signature,
  and twice with a right one. Expected: refused, refused, no second effect.
- **CSRF**: cross-site form or image request to a state-changing controller.
- **Upload**: extension, MIME, size, and whether the stored file is reachable.
- **Private data in cache**: same URL as customer A, then as a guest.
- **Enumeration and abuse**: coupon, gift card, email lookup, reset and
  contact endpoints without a rate limit.
- **Admin ACL**: a role without the module's resource opens the action URL.

## 5 · Containment for a live critical

Tell the user at once: what is open, how it was seen, what it exposes, and the
quickest reversible step. They decide and run it.

1. Block the path at the WAF, CDN or web server. For nginx, cover REST with and
   without the store code (`/rest/V1/…`, `/rest/<store>/V1/…`) and SOAP if
   enabled: every `webapi.xml` route is also a SOAP operation.
2. Turn the feature off in configuration, after checking in code that the
   switch really guards that endpoint.
3. `bin/magento module:disable Vendor_Module`: check dependents, needs a deploy.
4. Then: look for past use in access logs, rotate secrets that were readable,
   and get the vendor's fixed version.

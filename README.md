# Magento module review skill

A [Claude Code](https://code.claude.com/docs) skill that reviews any Magento 2,
Adobe Commerce or Mage-OS module for bugs, security holes, performance, upgrade
compatibility and dead code. No PRD needed.

It lists every entry point in the module (REST, GraphQL, storefront and admin
controllers, custom routers, standalone scripts) and flags risky ones. With a
shop URL it also checks those endpoints, and any you add, on the live store.

## Install

Copy the skill into a project, or into `~/.claude/skills/` for all projects:

```bash
git clone https://github.com/magenxcommerce/magento-module-review-skill
mkdir -p ~/.claude/skills
cp -r magento-module-review-skill/skills/magento-module-review ~/.claude/skills/
```

The scripts need Python 3.8 or later and no packages.

## Use

```
/magento-module-review <path, git URL, zip, package or Vendor_Module> [endpoints|quick|standard|deep]
/magento-module-review ./app/code/Acme/Demo endpoints --url=https://shop.example.com --endpoint="GET /demo/feed"
```

`standard` is the default. `endpoints` only maps and checks entry points.

## Live checks

Check only a store you own or are allowed to test. The script shows its request
plan first and sends nothing without `--authorized`. By default it does not call
write routes or run mutations, and it stores no response values. It can also
check a storefront that accepts known GraphQL documents only. See
[live-checks.md](skills/magento-module-review/references/live-checks.md).

## Test

```bash
python3 skills/magento-module-review/scripts/test_scripts.py
```

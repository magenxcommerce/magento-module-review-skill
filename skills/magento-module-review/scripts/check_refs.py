#!/usr/bin/env python3
"""Show the source line behind every file:line in a report, and flag dead ones.

    check_refs.py REVIEW.md MODULE_DIR [MODULE_DIR ...] [--core CORE_DIR]

Line numbers written from memory drift. Run this before a report goes out: read
each printed line next to the claim it supports. Exit code 1 means at least one
reference points at a missing file or a line past its end.

Standard library only, Python 3.8+.
"""
import argparse
import os
import re
import sys

REF = re.compile(r"(?<![\w/:.])((?:[\w.\-]+/)*[\w.\-]+\.(?:php|phtml|xml|graphqls|js|json|md|html|csv)):(\d+)(?:-(\d+))?")
SKIP = {".git", "node_modules"}


def index(roots):
    files = []
    for root in roots:
        for d, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            files += [os.path.join(d, n) for n in names]
    return files


def find(ref, roots, files):
    for root in roots:
        for base in (root, os.path.dirname(os.path.abspath(root))):
            path = os.path.join(base, ref)
            if os.path.isfile(path):
                return [path]
    return [f for f in files if f.endswith("/" + ref)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report")
    ap.add_argument("module", nargs="+")
    ap.add_argument("--core", action="append", default=[], help="Magento core source, for references into it; repeatable")
    a = ap.parse_args()
    roots = a.module + a.core
    files, bad, seen = index(roots), 0, set()
    with open(a.report, encoding="utf-8") as fh:
        text = fh.read()
    for m in REF.finditer(text):
        ref, line = m.group(1), int(m.group(2))
        if (ref, line) in seen:
            continue
        seen.add((ref, line))
        hits = find(ref, roots, files)
        if len(hits) > 1:
            print(f"?? {ref}:{line}  {len(hits)} files end with this path: write a longer one")
            continue
        if not hits:
            bad += 1
            print(f"!! {ref}:{line}  no such file")
            continue
        with open(hits[0], encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        if not 1 <= line <= len(lines):
            bad += 1
            print(f"!! {ref}:{line}  the file has {len(lines)} lines")
        else:
            print(f"   {ref}:{line}  {lines[line - 1].strip()[:140]}")
    print(f"{len(seen)} references, {bad} dead")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

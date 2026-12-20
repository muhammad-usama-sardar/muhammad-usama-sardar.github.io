#!/usr/bin/env python3
"""Check that the sha256 hashes in the page CSP match the inline script/style blocks.

Run:  python tools/check_csp.py [index.html]
Exit 0 when every script-src/style-src sha256 matches an inline block, 1 otherwise.
The CSP is only compared, never rewritten: this check does not loosen the policy.
"""
import base64
import hashlib
import pathlib
import re
import sys


def main(path="index.html"):
    text = pathlib.Path(path).read_text(encoding="utf-8")
    meta = re.search(r'<meta[^>]+Content-Security-Policy[^>]+content="([^"]+)"', text, re.I)
    if not meta:
        print("FAIL: no Content-Security-Policy meta found")
        return 1
    csp = meta.group(1)
    blocks = {"script": re.findall(r"<script>(.*?)</script>", text, re.S),
              "style": re.findall(r"<style[^>]*>(.*?)</style>", text, re.S)}
    ok = True
    for kind in ("script", "style"):
        m = re.search(r"%s-src([^;]*)" % kind, csp)
        stated = re.findall(r"'sha256-([^']+)'", m.group(1)) if m else []
        actual = [base64.b64encode(hashlib.sha256(b.encode("utf-8")).digest()).decode() for b in blocks[kind]]
        if len(stated) != len(actual):
            print("FAIL: %s-src lists %d sha256, page has %d inline block(s)" % (kind, len(stated), len(actual)))
            ok = False
        for i, h in enumerate(actual):
            if i < len(stated) and stated[i] == h:
                print("OK   %s block %d matches CSP sha256" % (kind, i + 1))
            else:
                print("FAIL %s block %d hash does not match the CSP" % (kind, i + 1))
                ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "index.html"))

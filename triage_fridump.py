#!/usr/bin/env python3
"""
triage_fridump.py - triage a fridump3 output directory (thousands of *_dump.data files)

Target-agnostic: works on any directory of *_dump.data files from any app.

Each fridump3 file is named after the base address of the memory range
(0x... = hex base; all-digit names are decimal chunk bases produced by the
splitter).  A hit at byte offset N in 0x7f0000000000_dump.data sits at live
address 0x7f0000000000 + N while the target process is still alive.

Usage:
    python3 triage_fridump.py ./dump
    python3 triage_fridump.py ./dump --out ./triage --utf16
    python3 triage_fridump.py ./dump --categories urls,jwt,bearer
    python3 triage_fridump.py ./dump --top 20
    python3 triage_fridump.py ./dump --package com.example
    python3 triage_fridump.py ./dump --regex session='sessionid=[a-f0-9]{32}'

Outputs (default ./triage_<dir> / or --out DIR):
    report.md          human-readable summary with top hits per category
    report.txt         same summary for the terminal
    <category>.txt     count<TAB>value, sorted by count
    category_hits.tsv  category, count, file, byte offset, live address, value
    hosts.txt          unique hostnames extracted from URLs
    jwt_decoded.jsonl  JWT header/payload decoded (base64url), if any found

Uses ripgrep (rg) when available, else falls back to a Python/bytes scan.
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from collections import OrderedDict
from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Patterns.  Keep them compatible with BOTH ripgrep (Rust regex: no
# lookaround / no backrefs) and Python's re module.
# --------------------------------------------------------------------------
CATEGORIES = [
    # name, regex
    ("urls", r"(?i)\b(?:https?|wss?)://[^\s\"'<>\\\x00-\x1f\x7f]{4,300}"),
    ("emails", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b"),
    ("ipv4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"),
    ("bearer", r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{16,}"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("private_key", r"-----BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY|CERTIFICATE)-----"),
    ("secret_assign", r"(?i)\b(?:api[_\-]?key|apikey|client[_\-]?secret|secret[_\-]?key|"
                      r"access[_\-]?token|auth[_\-]?token|refresh[_\-]?token|"
                      r"password|passwd|pwd|private[_\-]?key)\b"
                      r"\s*[\"']?\s*[:=]\s*[\"']?[^\s\"';,]{4,200}"),
    ("firebase", r"\b[a-z0-9\-]{3,63}\.(?:firebaseio\.com|firebasestorage\.app|"
                 r"cloudfunctions\.net|web\.app|appspot\.com|run\.app)\b"),
    ("api_paths", r"/(?:api|graphql|oauth2?|auth|v\d{1,2})/[A-Za-z0-9_./{}\-]{1,120}"),
    ("file_paths", r"/(?:data|sdcard|storage|mnt|system|vendor|proc|etc|var|tmp|private|Library|Documents|Users|home|opt|usr)/[A-Za-z0-9_.\-/]{3,140}"),
    ("package_refs", r"\b(?:com|org|net|io|me|dev|app|co|gov|edu|ac|ai)\.[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,6}\b"),
]

DEFAULT_CATS = [c[0] for c in CATEGORIES]


def sanitize(s):
    """Make a value safe for printing / single-line files."""
    return "".join(ch if (32 <= ord(ch) < 127) else " " for ch in s)


def clean_value(cat, s):
    if cat == "urls":
        s = s.rstrip(".,);'\"\\>]}")
    elif cat == "emails":
        s = s.rstrip(".")
    elif cat in ("api_paths", "file_paths"):
        s = s.rstrip(".,;'\"\\)]}")
    return s


def addr_of(path, offset):
    """Map (dump file, byte offset) -> live address hex string (best effort)."""
    name = os.path.basename(path)
    stem = name.split("_dump.data")[0]
    try:
        base = int(stem, 0) if stem.lower().startswith("0x") else int(stem, 10)
    except ValueError:
        return ""
    return "0x%x" % (base + offset)


class CatStore:
    def __init__(self, name, cap, pattern=""):
        self.name = name
        self.cap = cap
        self.pattern = pattern
        self.hits = 0
        self.capped = False
        # value -> [count, first_file, first_offset]
        self.values = OrderedDict()

    def add(self, value, path, offset):
        self.hits += 1
        rec = self.values.get(value)
        if rec is not None:
            rec[0] += 1
        elif len(self.values) < self.cap:
            self.values[value] = [1, path, offset]
        else:
            self.capped = True


# --------------------------------------------------------------------------
# Scanner backends: yield (path:str, offset:int, match:bytes)
# --------------------------------------------------------------------------
def scan_rg(dump_dir, pattern, glob):
    cmd = [
        "rg", "--no-heading", "--with-filename", "--byte-offset",
        "--only-matching", "--text", "--no-ignore", "--hidden",
        "--color", "never", "--no-messages",
        "--glob", glob,
        "-e", pattern, dump_dir,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for line in p.stdout:
            line = line.rstrip(b"\n").rstrip(b"\r")
            if not line:
                continue
            parts = line.split(b":", 2)
            if len(parts) != 3:
                continue
            f, off, match = parts
            try:
                off = int(off)
            except ValueError:
                continue
            yield f.decode("utf-8", "replace"), off, match
    finally:
        try:
            p.stdout.close()
        except Exception:
            pass
        p.wait()


def iter_data_files(dump_dir):
    for root, _dirs, files in os.walk(dump_dir):
        for fn in files:
            if fn.endswith(".data"):
                yield os.path.join(root, fn)


def scan_python(dump_dir, pattern, _glob):
    rx = re.compile(pattern.encode())
    for path in iter_data_files(dump_dir):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        for m in rx.finditer(data):
            yield path, m.start(), m.group(0)


def utf16_sweep(dump_dir, stores, max_files=1000000):
    """Optional: find UTF-16LE runs of printable ASCII, run categories on them."""
    wide = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")
    compiled = [(st, re.compile(st.pattern)) for st in stores.values()]
    n = 0
    for path in iter_data_files(dump_dir):
        n += 1
        if n % 500 == 0:
            sys.stderr.write("  utf16: %d files...\n" % n)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        for wm in wide.finditer(data):
            text = wm.group(0).decode("utf-16-le", "ignore")
            for st, rx in compiled:
                for m in rx.finditer(text):
                    val = clean_value(st.name, m.group(0))
                    off = wm.start() + 2 * m.start()
                    st.add(val, path, off)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def b64url_json(seg):
    padded = seg + "=" * (-len(seg) % 4)
    raw = base64.urlsafe_b64decode(padded.encode())
    return json.loads(raw)


def decode_jwt(tok):
    try:
        parts = tok.split(".")
        if len(parts) < 3:
            return None
        return {"header": b64url_json(parts[0]), "payload": b64url_json(parts[1])}
    except Exception:
        return None


def sorted_values(store):
    return sorted(store.values.items(), key=lambda kv: (-kv[1][0], kv[0]))


def write_outputs(dump_dir, out_dir, stores, selected, top_n):
    os.makedirs(out_dir, exist_ok=True)
    lines = []
    con = []

    files = []
    total_bytes = 0
    for root, _dirs, fns in os.walk(dump_dir):
        for fn in fns:
            if not fn.endswith(".data"):
                continue
            p = os.path.join(root, fn)
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            files.append((sz, p))
            total_bytes += sz
    files.sort(reverse=True)

    head = [
        "# fridump triage report",
        "",
        "Dump directory: `%s`" % dump_dir,
        "Files: %d  |  Total size: %.1f MiB" % (len(files), total_bytes / 1048576.0),
        "",
        "## Largest dump files",
        "",
        "| size | file |",
        "|---|---|",
    ]
    for sz, p in files[:15]:
        head.append("| %d | %s |" % (sz, sanitize(os.path.basename(p))))
    head.append("")

    rows = ["category\thits\tunique"]
    for name in selected:
        st = stores[name]
        rows.append("%s\t%d\t%d" % (name, st.hits, len(st.values)))
        if st.hits:
            lines.append("## %s — %d hits, %d unique" % (name, st.hits, len(st.values)))
            if st.capped:
                lines.append("(unique values capped at %d; some values not stored)" % st.cap)
            lines.append("")
            lines.append("| count | value | first location |")
            lines.append("|---|---|---|")
            for val, rec in sorted_values(st)[:25]:
                cnt, fp, off = rec
                loc = "%s @ %d (%s)" % (sanitize(os.path.basename(fp)), off, addr_of(fp, off) or "?")
                lines.append("| %d | `%s` | %s |" % (cnt, sanitize(val)[:220].replace("|", "\\|"), loc))
            lines.append("")

    md = head + ["## Counts", "", "| category | hits | unique |", "|---|---|---|"] + \
         ["| %s | %d | %d |" % (n, stores[n].hits, len(stores[n].values)) for n in selected] + \
         [""] + lines
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")

    # terminal-ish text report
    con.append("Dump directory: %s" % dump_dir)
    con.append("Files: %d | Total size: %.1f MiB" % (len(files), total_bytes / 1048576.0))
    con.append("")
    for name in selected:
        st = stores[name]
        if not st.hits:
            continue
        con.append("== %s: %d hits, %d unique ==" % (name, st.hits, len(st.values)))
        for val, rec in sorted_values(st)[:top_n]:
            cnt, fp, off = rec
            con.append("  %5d  %s" % (cnt, sanitize(val)[:220]))
            con.append("         %s @ %d -> %s" % (os.path.basename(fp), off, addr_of(fp, off) or "?"))
        con.append("")
    with open(os.path.join(out_dir, "report.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(con) + "\n")

    # per-category value files + hits tsv
    with open(os.path.join(out_dir, "category_hits.tsv"), "w", encoding="utf-8") as tsv:
        tsv.write("category\tcount\tfile\tbyte_offset\tlive_address\tvalue\n")
        for name in selected:
            st = stores[name]
            if not st.hits:
                continue
            with open(os.path.join(out_dir, "%s.txt" % name), "w", encoding="utf-8") as fh:
                for val, rec in sorted_values(st):
                    fh.write("%d\t%s\n" % (rec[0], sanitize(val)))
                    tsv.write("%s\t%d\t%s\t%d\t%s\t%s\n" % (
                        name, rec[0], os.path.basename(rec[1]), rec[2],
                        addr_of(rec[1], rec[2]), sanitize(val)))

    # hosts from URLs
    hosts = {}
    if "urls" in stores:
        for val, rec in stores["urls"].values.items():
            try:
                h = (urlsplit(val).hostname or "").lower()
            except Exception:
                h = ""
            if h:
                hosts[h] = hosts.get(h, 0) + rec[0]
    if hosts:
        with open(os.path.join(out_dir, "hosts.txt"), "w", encoding="utf-8") as fh:
            for h, cnt in sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0])):
                fh.write("%d\t%s\n" % (cnt, h))

    # JWT decode
    if "jwt" in stores and stores["jwt"].hits:
        with open(os.path.join(out_dir, "jwt_decoded.jsonl"), "w", encoding="utf-8") as fh:
            for val, rec in sorted_values(stores["jwt"]):
                dec = decode_jwt(val)
                fh.write(json.dumps({
                    "count": rec[0], "first_file": os.path.basename(rec[1]),
                    "offset": rec[2], "address": addr_of(rec[1], rec[2]),
                    "token": val, "decoded": dec,
                }, ensure_ascii=False) + "\n")

    return "\n".join(con), head, rows, hosts


def main():
    ap = argparse.ArgumentParser(
        description="Triage fridump3 *_dump.data output directories (any target app).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python3 triage_fridump.py ./dump\n"
               "  python3 triage_fridump.py ./dump --out ./triage --utf16\n"
               "  python3 triage_fridump.py ./dump --categories urls,jwt,bearer\n"
               "  python3 triage_fridump.py ./dump --package com.example\n"
               "  python3 triage_fridump.py ./dump --regex session='sessionid=[a-f0-9]{32}'\n")
    ap.add_argument("dump_dir", help="directory containing *_dump.data files")
    ap.add_argument("--out", default=None, help="output directory (default: triage_<basename>)")
    ap.add_argument("--categories", default=None,
                    help="comma separated subset of: " + ",".join(DEFAULT_CATS))
    ap.add_argument("--package", default=None, metavar="PREFIX",
                    help="restrict package_refs to this package prefix, e.g. com.example "
                         "(default: generic Java-style package names)")
    ap.add_argument("--regex", action="append", default=[], metavar="NAME=REGEX",
                    help="add a custom category (repeatable); the regex must be valid in "
                         "both ripgrep and Python re")
    ap.add_argument("--max-values", type=int, default=2000,
                    help="max unique values stored per category (default 2000)")
    ap.add_argument("--top", type=int, default=10, help="top N rows printed per category (default 10)")
    ap.add_argument("--utf16", action="store_true",
                    help="also sweep UTF-16LE (wide) strings (slower, pure Python)")
    ap.add_argument("--glob", default="*.data", help="ripgrep glob (default *.data)")
    args = ap.parse_args()

    if not os.path.isdir(args.dump_dir):
        ap.error("not a directory: %s" % args.dump_dir)

    patterns = dict(CATEGORIES)
    if args.package:
        patterns["package_refs"] = r"\b" + re.escape(args.package) + r"\.[A-Za-z0-9_.]{2,80}"
    for spec in args.regex:
        if "=" not in spec:
            ap.error("--regex expects NAME=REGEX, got: %s" % spec)
        name, rx = spec.split("=", 1)
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z0-9_]+", name or ""):
            ap.error("invalid custom category name: %r" % name)
        try:
            re.compile(rx)
        except re.error as e:
            ap.error("invalid regex for %s: %s" % (name, e))
        patterns[name] = rx

    all_cats = list(patterns)
    selected = all_cats if not args.categories else [c.strip() for c in args.categories.split(",") if c.strip()]
    for c in selected:
        if c not in patterns:
            ap.error("unknown category: %s (choose from %s)" % (c, ",".join(all_cats)))

    out_dir = args.out or ("triage_" + os.path.basename(os.path.abspath(args.dump_dir.rstrip("/"))))

    stores = {name: CatStore(name, args.max_values, patterns[name]) for name in selected}

    use_rg = shutil.which("rg") is not None
    print("Scanner: %s" % ("ripgrep" if use_rg else "python (rg not found)"))
    print("Dump dir: %s" % args.dump_dir)
    print("Output:  %s" % out_dir)
    print()

    for name in selected:
        st = stores[name]
        if use_rg:
            it = scan_rg(args.dump_dir, st.pattern, args.glob)
        else:
            it = scan_python(args.dump_dir, st.pattern, args.glob)
        for path, off, match in it:
            val = clean_value(name, match.decode("utf-8", "replace"))
            if val:
                st.add(val, path, off)
        print("  [%-14s] %8d hits  %5d unique%s" % (
            name, st.hits, len(st.values), "  (cap)" if st.capped else ""))

    if args.utf16:
        print("UTF-16LE sweep (this can take a while)...")
        utf16_sweep(args.dump_dir, stores)

    con, head, rows, hosts = write_outputs(args.dump_dir, out_dir, stores, selected, args.top)

    print()
    print(con)
    if hosts:
        print("== top hosts ==")
        for h, cnt in sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]:
            print("  %5d  %s" % (cnt, h))
    print()
    print("Wrote: %s" % out_dir)
    for fn in ("report.md", "report.txt", "category_hits.tsv", "hosts.txt", "jwt_decoded.jsonl"):
        p = os.path.join(out_dir, fn)
        if os.path.exists(p):
            print("  %s" % p)


if __name__ == "__main__":
    main()
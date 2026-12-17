# fridump3
Fridump is an open source memory dumping tool, primarily aimed to penetration testers and developers. Fridump is using the Frida framework to dump accessible memory addresses from any platform supported. It can be used from a Windows, Linux or Mac OS X system to dump the memory of an iOS, Android or Windows application.

This project is based on the following project: [https://https://github.com/rootbsd/fridump3](https://github.com/Nightbringer21/fridump) and I fixed suuport for newer Frida Versions

FYI: I will destroy this repo is the Fridump author will integrate the pending PR concerning Python3 support.

Usage
---

```
usage: fridump [-h] [-o dir] [-u] [-H HOST] [-v] [-r] [-s] [--max-size bytes] process

positional arguments:
  process               the process that you will be injecting to

optional arguments:
  -h, --help            show this help message and exit
  -o dir, --out dir     provide full output directory path. (def: 'dump')
  -u, --usb             device connected over usb
  -H HOST, --host HOST  device connected over IP
  -v, --verbose         verbose
  -r, --read-only       dump read-only parts of memory. More data, more errors
  -s, --strings         run strings on all dump files. Saved in output dir.
  --max-size bytes      maximum size of dump file in bytes (def: 20971520)
```

---

## Triaging Memory Dumps (`triage_fridump.py`)

### Why it is needed
Dumping a real-world Android, iOS, or desktop process with `fridump3` typically produces hundreds or thousands of raw `*_dump.data` files totaling hundreds of megabytes or more. Manually grepping through them—or relying solely on `fridump3 -s` (`strings`)—generates massive, unstructured output with heavy duplication, no prioritization, no UTF-16LE coverage, and no easy way to trace a hit back to its live address in memory.

`triage_fridump.py` is a target-agnostic post-dump triage tool that turns a raw `fridump3` dump directory into structured, prioritized reports:
- **Fast scanning with zero extra Python dependencies:** Uses `ripgrep` (`rg`) automatically when installed for high-speed scanning across thousands of files, and falls back to a pure-Python byte scanner otherwise.
- **Categorized & deduplicated findings:** Extracts, cleans, counts, and ranks high-signal artifacts (URLs, tokens, API keys, private keys, secret assignments, API/file paths, package references, etc.).
- **Live memory address mapping:** Each `fridump3` file is named after the range's base address (either hex `0x...` or decimal chunks from the splitter). Every finding records the source file, byte offset, and computed live memory address (`base + offset`) so you can inspect or modify it directly in the running process with Frida.
- **JWT decoding & host extraction:** Automatically base64url-decodes discovered JWT headers/payloads and aggregates unique hostnames from extracted URLs.
- **Optional UTF-16LE sweep:** Can scan wide-character strings (`--utf16`) commonly found in JVM/ART, Windows, and .NET memory.

### Usage

```
usage: triage_fridump.py [-h] [--out OUT] [--categories CATEGORIES]
                         [--package PREFIX] [--regex NAME=REGEX]
                         [--max-values MAX_VALUES] [--top TOP] [--utf16]
                         [--glob GLOB]
                         dump_dir

positional arguments:
  dump_dir              directory containing *_dump.data files

optional arguments:
  -h, --help            show this help message and exit
  --out OUT             output directory (default: triage_<basename>)
  --categories CATEGORIES
                        comma-separated subset of categories to scan
  --package PREFIX      restrict package_refs to this package prefix, e.g.
                        com.example (default: generic Java-style package names)
  --regex NAME=REGEX    add a custom category (repeatable; regex must be valid
                        in both ripgrep and Python re, i.e. no lookaround or
                        backreferences)
  --max-values MAX_VALUES
                        max unique values stored per category (default: 2000)
  --top TOP             top N rows printed per category in terminal output and
                        report.txt (default: 10)
  --utf16               also sweep UTF-16LE (wide) strings (slower, pure Python)
  --glob GLOB           ripgrep file glob (default: *.data)
```

### Examples

```bash
# Run default triage on a fridump3 output directory (writes to ./triage_dump)
python3 triage_fridump.py ./dump

# Write to a custom output folder and also scan UTF-16LE (wide) strings
python3 triage_fridump.py ./dump --out ./triage --utf16

# Scan only specific categories
python3 triage_fridump.py ./dump --categories urls,jwt,bearer

# Print top 20 results per category
python3 triage_fridump.py ./dump --top 20

# Restrict package_refs matches to a target app package
python3 triage_fridump.py ./dump --package com.example

# Add custom regex categories (repeatable)
python3 triage_fridump.py ./dump --regex session='sessionid=[a-f0-9]{32}'
```

### Built-in Categories
- `urls` — `http(s)://` and `ws(s)://` URLs
- `emails` — email addresses
- `ipv4` — IPv4 addresses
- `jwt` — JSON Web Tokens (`eyJ...`)
- `bearer` — `Bearer <token>` authorization values
- `google_api_key` — Google API keys (`AIza...`)
- `aws_key` — AWS access key IDs (`AKIA...` / `ASIA...`)
- `private_key` — PEM private key and certificate headers (`-----BEGIN ...-----`)
- `secret_assign` — key/value assignments for secrets (`api_key`, `client_secret`, `access_token`, `auth_token`, `refresh_token`, `password`, `private_key`, etc.)
- `firebase` — Firebase / Google Cloud endpoints (`firebaseio.com`, `firebasestorage.app`, `cloudfunctions.net`, `web.app`, `appspot.com`, `run.app`)
- `api_paths` — common API route paths (`/api/...`, `/graphql/...`, `/oauth...`, `/auth/...`, `/v1/...`)
- `file_paths` — common Android, iOS, and Unix filesystem paths
- `package_refs` — reverse-DNS package identifiers (or scoped via `--package`)

### Output Files
All results are written to `./triage_<dump_dir>` (or the directory given by `--out`):

| File | Description |
|---|---|
| `report.md` | Markdown summary with largest dump files, category counts, and top 25 hits per category with file, offset, and live address |
| `report.txt` | Plain-text summary formatted for the terminal (top `--top` hits per category) |
| `<category>.txt` | Per-category deduplicated hits (`count<TAB>value`), sorted by frequency |
| `category_hits.tsv` | Tab-separated table (`category`, `count`, `file`, `byte_offset`, `live_address`, `value`) for further filtering |
| `hosts.txt` | Unique hostnames extracted from `urls`, sorted by count (created if URLs are found) |
| `jwt_decoded.jsonl` | Base64url-decoded JWT headers and payloads with file, offset, and live address (created if JWTs are found) |


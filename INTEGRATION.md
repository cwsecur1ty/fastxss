# FastXSS Integration Guide

FastXSS can run as a standalone scanner or as a subprocess called by external tools. This document covers the integration interface.

---

## Subprocess Mode

Use `--quiet` to suppress banner, color, and progress output. Combine with `--output-format json` for machine-readable results.

```bash
fastxss -t https://target.com --output-format json -o results.json --quiet
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No vulnerabilities found |
| `1` | One or more vulnerabilities found |
| `2` | Invalid arguments, or a credential or `--header` that can't be used. Nothing was sent |

```bash
fastxss -t https://target.com --output-format json --quiet
if [ $? -eq 1 ]; then
  echo "XSS vulnerabilities detected"
fi
```

---

## Pre-Crawled URLs (`--urls-file` + `--no-crawl`)

Skip FastXSS's built-in crawler and scan a list of URLs provided by an external tool.

**urls.txt** (one URL per line):
```
https://target.com/
https://target.com/login
https://target.com/search?q=test
https://target.com/profile?id=1
https://target.com/api/users
```

```bash
fastxss -t https://target.com \
  --urls-file urls.txt \
  --no-crawl \
  --output-format json \
  -o results.json \
  --quiet
```

FastXSS will:
1. Fetch each URL to get the response body
2. Extract forms and parameters from the HTML
3. Run all enabled scanners against each URL
4. Skip crawling/link discovery entirely

Lines starting with `#` are ignored.

---

## Pre-Discovered Forms (`--forms-file`)

Pass forms discovered by an external crawler. FastXSS will test them for XSS without needing to find them itself.

**forms.json** format:
```json
[
  {
    "action": "https://target.com/login",
    "method": "POST",
    "fields": [
      {
        "name": "email",
        "field_type": "email",
        "value": null,
        "required": true
      },
      {
        "name": "password",
        "field_type": "password",
        "value": null,
        "required": false
      }
    ],
    "enctype": null
  },
  {
    "action": "https://target.com/search",
    "method": "GET",
    "fields": [
      {
        "name": "q",
        "field_type": "text",
        "value": "",
        "required": false
      }
    ],
    "enctype": null
  }
]
```

```bash
fastxss -t https://target.com \
  --urls-file urls.txt \
  --forms-file forms.json \
  --no-crawl \
  --output-format json \
  --quiet
```

### FormData Schema

| Field | Type | Description |
|-------|------|-------------|
| `action` | string | Form submission URL |
| `method` | string | `GET` or `POST` |
| `fields` | array | List of form fields |
| `enctype` | string or null | Encoding type (e.g. `multipart/form-data`) |

### FormField Schema

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Field name attribute |
| `field_type` | string | Input type: `text`, `email`, `password`, `hidden`, `textarea`, etc. |
| `value` | string or null | Default value |
| `required` | bool | Whether field is required |

---

## Authentication Passthrough

Pass authentication context from the calling tool. Pass credentials through a file or the environment, not on the command line, where other local users can read them in the process list.

```bash
# Cookie from a file (on Unix it must be mode 0600 or stricter, or FastXSS refuses it)
fastxss -t https://example.com --cookie-file /run/scan/cookie --quiet

# Bearer token from the environment
FASTXSS_BEARER_TOKEN="$TOKEN" fastxss -t https://example.com --quiet

# Custom headers: one per --header, never split on commas
fastxss -t https://example.com \
  --header "User-Agent: Example/1.0 (compatible, +https://example.com/scanner)" \
  --header "X-Run-Token: run-1234" \
  --quiet
```

### Credential sources

| Credential | Flag (discouraged) | File | Environment variable |
|------------|--------------------|------|----------------------|
| Cookie header value | `--cookie <STRING>` | `--cookie-file <PATH>` | `FASTXSS_COOKIE` |
| Bearer token (sent as `Authorization: Bearer <token>`) | `--bearer-token <TOKEN>` | `--bearer-token-file <PATH>` | `FASTXSS_BEARER_TOKEN` |

- **Precedence:** the flag, then the file, then the environment variable. A flag and its file can't be given together (exit `2`). An empty variable counts as unset.
- **File permissions:** on Linux and macOS a credential file must be mode `0600` or stricter (`0400`). A file with any group or other permission, or the execute bit, is refused (exit `2`). The mode is checked on the opened file. On Windows the permissions aren't checked, because NTFS uses ACLs rather than mode bits: keep the file somewhere only the scanning account can read.
- **Contents:** one line. Surrounding whitespace and a trailing newline are removed. A line break inside the value, or a character an HTTP header can't carry, is refused (exit `2`). Files over 64 KiB are refused.
- **Errors** name the flag, file or variable, never the value.
- `--cookie` and `--bearer-token` still work as before.

### Headers

- `--header "Name: value"` sets one header and is never split, so the value may contain commas (a browser User-Agent, an `Accept` list). Repeat it for more headers. A malformed `--header` exits with code `2`, and the message gives its position, not its value.
- `--headers "A: 1,B: 2"` works as before: it is split on every comma, so it can't carry a value that contains one.
- When the same header is set more than once, the later source wins, in this order: `--headers`, `--header` (in order), the cookie, the bearer token. A `User-Agent` header replaces FastXSS's built-in one.

---

## Payload Hosts (`--oast-domain`)

FastXSS payloads never name a real third-party domain. A stored payload can stay in the target's data after the scan and load in a real visitor's browser, so any host a payload names is one you control or one that can't resolve:

- Payloads that load an external resource (for example the stored `<script src=//…>` payload) name `<canary>.<oast-domain>`. Use `--oast-domain` to give your own callback (OAST) server's domain. The canary label lets you match a callback to the injection that caused it.
- Without `--oast-domain`, they name `<canary>.fastxss.invalid`.
- Payloads that are only checked for reflection always name `fastxss.invalid`.
- `.invalid` is a reserved top-level domain (RFC 2606) that never resolves, so a browser that renders such a payload makes no request.

`--oast-domain` takes a domain name only: no scheme, port, path or IP address. FastXSS doesn't poll the OAST server; correlate callbacks on the server's side using the canary. A custom `--wordlist` can use the `{{OAST}}` placeholder, alongside `{{CANARY}}`.

Blind XSS payloads use the same scheme: they call `<canary>.<oast-domain>`, and every blind injection is listed in the report's `blind_injections` (below). Blind scanning runs only with `--oast-domain`: FastXSS has no callback listener of its own, so without it blind scanning is skipped. (The listener and its `--callback-host`, `--callback-port` and `--blind-wait-secs` flags have been removed; they are usage errors, exit code 2.) A blind payload only proves that it ran: one request to its callback host carrying the canary, with nothing read from the page or the visitor.

---

## Output Formats

### JSON File (`-o results.json`)

```bash
fastxss -t https://target.com --output-format json -o results.json --quiet
```

The report is a JSON object with two top-level arrays: `findings` and `blind_injections`.

```json
{
  "findings": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "scanner_type": "Reflected",
      "severity": "High",
      "confidence": "Confirmed",
      "url": "https://target.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
      "injection_point": {
        "name": "q",
        "location": "Query",
        "original_value": "test",
        "context": null
      },
      "payload": "<script>alert('fxssabcd1234')</script>",
      "evidence": "...surrounding HTML...",
      "request": {
        "method": "GET",
        "url": "https://target.com/search?q=...",
        "headers": [],
        "body": null
      },
      "response_status": 200,
      "context": "ScriptBlock",
      "timestamp": "2026-04-05T12:00:00Z"
    }
  ],
  "blind_injections": [
    {
      "canary": "i7b7da811k3m9ab0x",
      "url": "https://target.com/feedback",
      "injection_point": "message",
      "location": "Body",
      "method": "POST",
      "payload_host": "i7b7da811k3m9ab0x.oast.example.com"
    }
  ]
}
```

**Output shape.** Earlier versions wrote a bare JSON array of findings. From this version the report is an object; the findings are under `findings`. A reader that accepted either an array or an object with a `findings` key needs no change.

**`blind_injections`** records every blind-XSS injection the run made, so an orchestrator that polls its OAST server can match a callback to the injection that caused it. It is populated whenever blind scanning runs, and empty when it doesn't (`--disable-blind`, or no `--oast-domain`). Each entry:

| Field | Type | Description |
|-------|------|-------------|
| `canary` | string | The canary embedded in the payload; the callback carries it back. Unique per injection |
| `url` | string | Where the payload was injected: the form's action, or the page URL for a query-parameter or header injection |
| `injection_point` | string | The parameter, form-field or header name |
| `location` | string | `Query` (query parameter, or a field of a GET form), `Body` (a field of a POST form), or `Header` |
| `method` | string | The HTTP method the injection used |
| `payload_host` | string | The host the payload calls back to: `<canary>.<oast-domain>` |

FastXSS reports no blind finding itself: poll your OAST server and correlate each callback by `canary`. A callback can arrive long after the scan, whenever someone renders the stored payload.

### JSON to stdout (pipe-friendly)

```bash
fastxss -t https://target.com --output-format json --quiet | jq '.'
```

When `--quiet` is set with `--output-format json` and no `-o` file, the same JSON object (with `findings` and `blind_injections`) is written to stdout.

### Real-Time JSON Streaming (`--json-stream`)

Findings written as JSONL (one JSON object per line) as they're discovered:

```bash
fastxss -t https://target.com --json-stream findings.jsonl --quiet &
tail -f findings.jsonl | jq .
```

Each line is a complete JSON finding object. Useful for long-running scans where you want results before the scan finishes.

### HTML Report

```bash
fastxss -t https://target.com --output-format html -o report.html
```

Self-contained dark-themed HTML with severity stats and expandable evidence.

---

## Finding Schema

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | Unique finding identifier |
| `scanner_type` | string | `Reflected`, `Stored`, `Dom`, `Blind` |
| `severity` | string | `Critical`, `High`, `Medium`, `Low`, `Info` |
| `confidence` | string | `Confirmed`, `High`, `Medium`, `Low` |
| `url` | string | URL where vulnerability was found |
| `injection_point.name` | string | Parameter/field name |
| `injection_point.location` | string | `Query`, `Body`, `Header`, `Cookie`, `Fragment`, `Path` |
| `payload` | string | XSS payload that triggered the finding |
| `evidence` | string | Response excerpt around the reflection |
| `request` | object | HTTP request details (method, url, headers, body) |
| `response_status` | int | HTTP status code |
| `context` | string or null | HTML context where payload landed |
| `timestamp` | string | ISO 8601 timestamp |
| `waf_detected` | string or null | WAF name if detected |
| `csp_info` | string or null | CSP weakness summary |

---

## Typical Integration Pattern

```python
import os
import subprocess
import json

def run_fastxss(target, urls=None, forms=None, cookie=None, user_agent=None, oast_domain=None):
    cmd = [
        "fastxss",
        "-t", target,
        "--output-format", "json",
        "-o", "results.json",
        "--quiet",
        "--disable-dom",
        "--disable-blind",
    ]

    if urls:
        cmd += ["--urls-file", urls, "--no-crawl"]
    if forms:
        cmd += ["--forms-file", forms]
    if user_agent:
        cmd += ["--header", f"User-Agent: {user_agent}"]  # commas are fine
    if oast_domain:
        cmd += ["--oast-domain", oast_domain]
    if run_token:
        cmd += ["--canary-prefix", run_token]  # 1-16 chars, [a-z][a-z0-9]*

    # Credentials go through the environment, not the command line.
    env = dict(os.environ)
    if cookie:
        env["FASTXSS_COOKIE"] = cookie

    result = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if result.returncode == 2:
        raise ValueError(result.stderr.strip())  # bad arguments; nothing was sent

    findings, blind_injections = [], []
    try:
        with open("results.json") as f:
            data = json.load(f)
        if isinstance(data, dict):            # current shape
            findings = data.get("findings", [])
            blind_injections = data.get("blind_injections", [])
        elif isinstance(data, list):          # older FastXSS wrote a bare array
            findings = data
    except (FileNotFoundError, json.JSONDecodeError):
        pass

    return {
        "has_vulns": result.returncode == 1,
        "findings": findings,
        "blind_injections": blind_injections,  # match OAST callbacks by canary
        "stderr": result.stderr,
    }
```

(Add `run_token` to the function's parameters; it becomes `--canary-prefix` so every marker FastXSS sends carries the run token.)

---

## Scanner Selection

Disable scanners you don't need for faster runs:

```bash
# Reflected only (fastest, no browser needed)
fastxss -t https://target.com --disable-dom --disable-blind --disable-stored --quiet

# Skip browser-based scanning
fastxss -t https://target.com --disable-dom --quiet

# Include everything
fastxss -t https://target.com --test-apis --test-graphql --test-crlf --waf-detect
```

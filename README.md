# Guardrail MCP

Guardrail MCP is a small, local-first Model Context Protocol server that removes
credentials and personal data from text before that text is handed to a language
model, an agent, or a log pipeline. The tools are deterministic regular-expression
scrubbers: they run in-process, make no network calls, and consume no model
tokens.

The project is intentionally narrow. It is a guardrail, not a data-loss
prevention platform, and it only recognises the shapes listed below plus any
expressions you configure yourself.

## Features

- Credential redaction for cloud keys, tokens, private-key blocks, and common
  named secret assignments.
- Personal-data redaction for e-mail addresses, North American and international
  phone numbers, and range-checked IPv4 addresses.
- A combined `redact_all` tool that applies both passes in the correct order.
- An `assess_exposure` tool that returns a structured JSON risk summary without
  echoing the matched values.
- A `dry_run` switch on every redaction tool so reviewers can compare the
  original and redacted text locally.
- Extra regular expressions loaded at runtime from JSON.
- A configurable input-length guard.
- A pytest suite, including an in-memory MCP client test that exercises the
  registered tool surface end to end.

## Install

Python 3.11 or newer is required.

```bash
python -m venv .venv
. .venv/Scripts/activate    # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

With `uv`:

```bash
uv sync --extra dev
```

## Run

```bash
guardrail-mcp
```

The server listens on `http://127.0.0.1:8000` and exposes the SSE endpoint at
`/sse`. Starting it through Python works too:

```bash
python -m guardrail_mcp.server
```

Point any MCP client at `http://127.0.0.1:8000/sse`. The server binds to
loopback only; put authentication and TLS in front of it if you expose it to a
network.

## Tools

| Tool | Behaviour |
| --- | --- |
| `redact_credentials(text, dry_run=False)` | Replaces API keys, bearer tokens, JWTs, private-key blocks, and named secret values with `<credential>`. |
| `redact_personal_data(text, dry_run=False)` | Replaces e-mail addresses, phone numbers, and IPv4 addresses with `<pii>`. |
| `redact_all(text, dry_run=False)` | Runs the credential pass followed by the personal-data pass. |
| `assess_exposure(text)` | Returns `risk`, `total_findings`, and per-category counts as JSON. |

Example with synthetic values only:

```text
input:  key=AKIAIOSFODNN7EXAMPLE mail=test@example.com phone=+1-555-123-4567 host=192.0.2.10
output: key=<credential> mail=<pii> phone=<pii> host=<pii>
```

`assess_exposure` returns:

```json
{
  "risk": "high",
  "total_findings": 4,
  "counts": {
    "credentials": 1,
    "email_addresses": 1,
    "phone_numbers": 1,
    "ipv4_addresses": 1,
    "custom_pii": 0
  }
}
```

### Dry-run audits

Pass `dry_run=True` to receive both versions of the text:

```json
{
  "original": "token=sk-example12345678",
  "redacted": "token=<credential>",
  "changed": true,
  "hits": 1
}
```

`redact_all` adds separate `credential_hits` and `pii_hits` fields. Treat the
`original` field as sensitive: it exists for local comparison, not for logging.

## Configuration

| Variable | Effect |
| --- | --- |
| `GUARDRAIL_MAX_LENGTH` | Maximum accepted input length in characters. Defaults to `20000`. Set to `0` to disable the guard. Inputs above the limit raise an error. |
| `GUARDRAIL_PATTERNS` | Inline JSON or a path to a JSON file containing additional expressions. |

Extra patterns are grouped by category. A simple object form:

```json
{
  "credentials": ["\\bACME-[A-Z0-9]{8}\\b"],
  "pii": ["\\bEMP-\\d{6}\\b"]
}
```

An array form is also accepted:

```json
[
  {"name": "acme_token", "category": "credential", "pattern": "\\bACME-[A-Z0-9]{8}\\b"},
  {"name": "employee_id", "category": "pii", "pattern": "\\bEMP-\\d{6}\\b"}
]
```

Set it inline in bash:

```bash
export GUARDRAIL_PATTERNS='{"credentials":["\\bACME-[A-Z0-9]{8}\\b"]}'
```

Or in PowerShell:

```powershell
$env:GUARDRAIL_PATTERNS = '{"credentials":["\\bACME-[A-Z0-9]{8}\\b"]}'
```

To load a file instead, set `GUARDRAIL_PATTERNS` to its path. Invalid JSON,
unknown categories, and invalid expressions fail fast with a descriptive error.

## Test

```bash
python -m pytest -q
```

The suite uses fake fixtures, including `AKIAIOSFODNN7EXAMPLE`,
`test@example.com`, `+1-555-123-4567`, and `192.0.2.10`. It checks that redacted
output never contains those raw values, that dry runs return both versions, that
extra patterns load from JSON, and that the length guard rejects oversized input.

## Limitations

- Regular expressions cannot prove that a document is free of secrets or
  personal data. Novel formats, encoded values, images, and free-form prose can
  bypass every pattern.
- Redaction changes text. Business logic that depends on the original values
  should receive them through a separate trusted channel, not through this
  server's output.
- The dry-run response deliberately includes the original text and must never be
  written to shared logs or sent to a model.
- Detection quality depends on the patterns you enable. Review and test custom
  expressions against your own data before relying on them.

## License

No redistribution license is included in this repository. Add an explicit
license, and confirm you have the right to redistribute the code, before
publishing it.

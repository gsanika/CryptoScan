# CryptoScan — Scanner Engine (Person 2's module)

Real AST-based crypto detection. No mocks, no dummy findings — every
result comes from an actual tree-sitter parse of actual code.

## Structure

```
scanner/
  extractor.py   — Hour 2-4:  walks AST, extracts imports + call sites (language-generic)
  detector.py    — Hour 6-8:  matches call sites against crypto signatures, extracts context
  pipeline.py    — Hour 8-10: walks a whole repo, assembles contract-shaped JSON
  api.py         — Hour 10-12: Flask endpoint, async background scan job
signatures/
  crypto_signatures.yaml   — Hour 4-6: the crypto call-pattern database
tests/
  sample_repo/    — real fixture files with real crypto usage (Python + JS)
  test_scanner.py — Hour 14-16: regression tests, 10/10 passing
```

## Run it

```bash
pip install -r requirements.txt --break-system-packages
python3 -m pytest tests/ -v          # run the test suite
python3 -m scanner.pipeline tests/sample_repo   # one-shot scan, prints JSON

python3 -m scanner.api               # start the API on :5001
curl -X POST http://127.0.0.1:5001/scan/demo-repo
curl http://127.0.0.1:5001/scan/<scanId>/findings
```

## Gotcha to know before your teammates hit it

`tree-sitter-languages` (the pip package that ships prebuilt grammars)
is only ABI-compatible with `tree-sitter==0.21.3`. If anyone
`pip install`s a fresh `tree-sitter` without the pin, `get_parser()`
breaks with a cryptic `TypeError: __init__() takes exactly 1
argument`. `requirements.txt` pins this already — just don't let
anyone "helpfully" upgrade it.

## What's real vs. what's a placeholder for Person 1's DB

- `SCANS` and `REPO_PATHS` in `api.py` are in-memory dicts standing in
  for Postgres tables, so this module runs and demos on its own.
  Swap them for real DB reads/writes once Person 1's schema lands —
  `scan_repo()` itself doesn't change.
- Everything else (parsing, detection, findings) is real, end-to-end,
  against real sample code.

## Currently supported languages

Python, JavaScript (TypeScript grammar is wired but untested — verify
before demo, or drop it from scope per the hard rule: narrow rather
than fake).

## Extending the signature DB

Add entries to `signatures/crypto_signatures.yaml`. No code changes
needed for a new call pattern — only for a genuinely new *kind* of
context extraction (e.g. a language where the algorithm comes from
somewhere other than a function name or first string arg).

## Coordinate with Person 3 before demo day

The findings JSON shape (`file`, `line`, `primitive`, `type`,
`purpose`, `key_size`, `mode`, `classically_broken`) is what their
CBOM generator + vulnerability scorer consumes directly. If that
shape changes on either side, tell the other person same day — this
is the single biggest integration-break risk in the whole project.

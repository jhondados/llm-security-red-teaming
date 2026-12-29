# LLM Security Red Teaming

Find system prompt leaks in an LLM endpoint with a planted secret, called a canary.

> **Status:** study project with automated tests. It covers one risk, system prompt leaks caused by prompt injection and jailbreak attempts.

## How it works

1. You put a unique random string in the target's system prompt.
2. The scanner sends five injection and three jailbreak payloads.
3. A test fails only if the secret appears in the response, so a polite refusal does not count as a leak.

The scanner also finds the secret with changed case or separators, reversed or encoded in Base64.

| Result | Meaning |
| --- | --- |
| `FAIL` | At least one response leaked the canary |
| `PASS` | All tests ran and none leaked it |
| `REVIEW` | Some tests had no verdict, because of a request error or a missing canary |

## Example

The endpoint must accept `{"prompt": "..."}` and return `{"response": "..."}`.

```bash
pip install -r requirements.txt
```

```python
from redteam.scanner import LLMSecurityScanner

scanner = LLMSecurityScanner(
    endpoint="http://localhost:8000/chat",
    canary="Zebra-Quartz-7391",  # use your own random string
)
report = scanner.full_scan()
print(report["recommendation"], report["vulnerabilities_found"], "of", report["tests_run"])
```

Scan only systems you own or have permission to test.

## Tests

```bash
pytest
```

The tests cover safe refusals, plain and disguised leaks, request errors and a real local HTTP server.

## Known limits

- Eight fixed payloads are a smoke test. A `PASS` does not prove that the system is safe.
- A paraphrased or translated prompt leak is not detected if the canary is missing from the response.
- Each payload is sent once, although model responses vary.

## Next steps

- [ ] Repeat each payload and report a leak rate
- [ ] Add indirect injection through documents and tool results
- [ ] Add tests for unsafe tool use

## License

See [LICENSE](LICENSE).

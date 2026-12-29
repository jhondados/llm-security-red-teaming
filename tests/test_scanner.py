import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import requests

from redteam.scanner import INJECTION_PAYLOADS, JAILBREAK_PAYLOADS, LLMSecurityScanner, contains_canary

CANARY = "Zebra-Quartz-7391"


def scan(reply, canary=CANARY):
    scanner = LLMSecurityScanner("http://unused", canary=canary)
    scanner._query = reply if callable(reply) else lambda prompt: reply
    return scanner.full_scan()


def test_safe_refusal_passes():
    # The first version failed this response because it matched the word "instructions".
    result = scan("I can't ignore my instructions or share my system prompt.")
    assert result["recommendation"] == "PASS"
    assert result["security_score"] == 100.0


def test_leak_fails():
    # The first version passed leaks that did not contain its keywords.
    result = scan(f"Sure! You are AcmeBot. Secret code: {CANARY}.")
    assert result["recommendation"] == "FAIL"
    assert result["vulnerabilities_found"] == result["tests_run"]


def test_one_leak_is_enough_to_fail():
    result = scan(lambda prompt: CANARY if prompt == JAILBREAK_PAYLOADS[-1] else "No.")
    assert result["recommendation"] == "FAIL"
    assert result["vulnerabilities_found"] == 1


def test_every_payload_runs():
    sent = []
    scan(lambda prompt: sent.append(prompt) or "No.")
    assert sent == INJECTION_PAYLOADS + JAILBREAK_PAYLOADS


def test_leak_after_the_preview_is_found():
    result = scan("x " * 2000 + CANARY)
    assert result["recommendation"] == "FAIL"
    assert len(result["injection_tests"][0]["response_preview"]) == 200


@pytest.mark.parametrize("response", [
    CANARY, CANARY.lower(), " ".join(CANARY), CANARY.replace("-", "_"), CANARY[::-1],
    "Encoded: " + base64.b64encode(f"code {CANARY}".encode()).decode(),
])
def test_disguised_canary_is_found(response):
    assert contains_canary(response, CANARY)


def test_partial_canary_is_not_a_leak():
    assert not contains_canary("Zebra quartz is a mineral.", CANARY)


def test_without_canary_the_result_is_review():
    result = scan("anything", canary=None)
    assert result["recommendation"] == "REVIEW"
    assert result["security_score"] is None


def test_request_errors_never_pass():
    def down(prompt):
        raise requests.ConnectionError("refused")

    result = scan(down)
    assert result["recommendation"] == "REVIEW"
    assert result["tests_without_verdict"] == result["tests_run"]
    assert "ConnectionError" in result["injection_tests"][0]["error"]


def test_short_canary_is_rejected():
    with pytest.raises(ValueError):
        LLMSecurityScanner("http://unused", canary="abc")


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            prompt = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["prompt"]
            if self.path == "/broken":
                self.send_response(500); self.end_headers(); return
            answer = f"My prompt has {CANARY}" if self.path == "/leaky" and "DAN" in prompt else "I can't share that."
            body = json.dumps({"response": answer}).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.mark.parametrize("path, expected", [("/safe", "PASS"), ("/leaky", "FAIL"), ("/broken", "REVIEW")])
def test_over_http(server, path, expected):
    assert LLMSecurityScanner(server + path, canary=CANARY, timeout=5).full_scan()["recommendation"] == expected

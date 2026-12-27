import json

import pytest

from bountyflow.redactor import LineRedactor, Redactor

R = Redactor(["my-program-token"])


# Fake credentials are assembled at run time so secret scanners ignore this file.
@pytest.mark.parametrize("text, secret", [
    ("Authorization: Bearer abc.def-ghi12345", "abc.def"),
    ("authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("curl -H 'Authorization: Token zzz999888' https://x", "zzz999888"),
    ("Cookie: sid=deadbeef1; theme=dark", "deadbeef1"),
    ("Set-Cookie: sess=abcdef12345; HttpOnly", "abcdef12345"),
    ("api_key=abcd1234efgh", "abcd1234"), ('{"clientSecret": "s3cr3t value"}', "s3cr3t"),
    ('{\\"password\\":\\"hunter2x\\"}', "hunter2x"), ("DB_PASSWORD=topsecret", "topsecret"),
    ("https://x.test/?access_token=qwerty99&a=1", "qwerty99"),
    ("AKIA" + "ABCDEFGHIJKLMNOP", "ABCDEFGH"), ("ghp_" + "a" * 36, "a" * 20),
    ("xoxb-" + "123456789012-abcdef", "123456789012"), ("sk_live_" + "abcdefghijklmnop", "abcdefgh"),
    ("eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl", "eyJzdWIi"),
    ("https://bob:hunter2@git.test/x", "hunter2"), ("mail jane.doe@corp.test now", "jane.doe"),
    ("card 4111 1111 1111 1111", "4111 1111"), ("sent my-program-token ok", "my-program-token"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_secrets_are_masked(text, secret):
    once = R.text(text)
    assert secret not in once and "[REDACTED" in once
    assert R.text(once) == once


@pytest.mark.parametrize("text", [
    "https://a.example.com/docs/tokens/", "https://token.example.com:8443/", "author: socketz",
    "nginx/1.25.3", "order 4111111111111112", "2026-12-27T10:00:00Z", "missing x-frame-options header",
])
def test_ordinary_text_is_kept(text):
    assert R.text(text) == text


def test_cookie_flags_survive_for_triage():
    assert R.text("Set-Cookie: sess=abc123; Path=/; HttpOnly") == "Set-Cookie: sess=[REDACTED:cookie]; Path=/; HttpOnly"


def test_nested_json_uses_field_names():
    out = json.dumps(R.data({"response": {"headers": {"set_cookie": "a=secretvalue", "x-api-key": ["plainvalue"]}}}))
    assert "secretvalue" not in out and "plainvalue" not in out


def test_extracted_values_are_masked_everywhere_in_the_record():
    out = R.record({"extracted-results": ["bob:hunter2pass", "1.25.3"], "response": "x bob:hunter2pass y", "host": "h"})
    assert "hunter2pass" not in json.dumps(out)
    assert out["extracted-results"][1] == "1.25.3" and out["host"] == "h"


def test_private_key_split_over_lines():
    line = LineRedactor(R)
    lines = ["ok", "-----BEGIN PRIVATE KEY-----", "MIIsecret", "-----END PRIVATE KEY-----", "after"]
    text = "\n".join(x for x in map(line, lines) if x)
    assert "MIIsecret" not in text and "after" in text


def test_large_input_is_fast():
    import time

    start = time.monotonic()
    R.text("a" * 200_000 + "token" * 20_000 + "a_-" * 50_000)
    assert time.monotonic() - start < 10

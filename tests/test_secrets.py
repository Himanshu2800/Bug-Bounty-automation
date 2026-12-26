import json

import pytest

from bug_bounty.checks import CheckContext, run_checks
from bug_bounty.discovery import build_probe
from bug_bounty.fingerprint import fingerprint_service
from bug_bounty.scope import ScopeGate
from bug_bounty.secrets_scan import entropy, scan_secrets
from bug_bounty.store import Store

AWS = "AKIAZ7QXKLMNPRSTUVWX"
SLACK = "xoxb-6182735094516-7405926183057-Qw8ZrT2yUxLpV5nB9cMd"
GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
GENERIC = "Zk9d83HfPq02LmXv7TgYb41wRsNc"


def test_rules_match_and_mask():
    js = f'''var a="{AWS}"; var s="{SLACK}"; var g="{GH}";
    const k = {{ stripe: "{STRIPE}", maps: "{GOOGLE}" }};
    cfg = {{ "client_secret": "{GENERIC}" }};'''
    found = {f["type"]: f for f in scan_secrets(js, "https://example.com/app.js")}
    assert set(found) == {"aws-access-key-id", "slack-token", "github-token", "stripe-live-secret", "google-api-key", "generic-secret"}
    for f in found.values():
        assert "…" in f["masked"] and len(f["masked"]) < 20
    dumped = json.dumps(list(found.values()))
    for full in (AWS, SLACK, GH, STRIPE, GOOGLE, GENERIC):
        assert full not in dumped                                  # full values are never kept, even in the context line
    assert found["google-api-key"]["low_signal"] and not found["aws-access-key-id"]["low_signal"]


@pytest.mark.parametrize("text", [
    'api_key = "your_api_key_goes_here_please"', 'password: "aaaaaaaaaaaaaaaaaaaaaaaa"', 'secret="changeme-changeme-changeme"',
    'token: "AKIAEXAMPLEEXAMPLE12"', "var x = 'just a normal long string of text here'", 'secret = "abcdefghijklmnopqrst"',
])
def test_placeholders_and_low_entropy_ignored(text):
    assert scan_secrets(text, "x") == []


def test_private_key_and_minified_context():
    big = "a=1;" * 200 + f'k="{SLACK}";' + "b=2;" * 200
    [f] = scan_secrets(big, "x")
    assert len(f["context"]) <= 170 and SLACK not in f["context"]
    assert scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIEow", "x")[0]["type"] == "private-key"


def test_dedup_same_secret_once():
    assert len(scan_secrets(f'a="{SLACK}"; b="{SLACK}";', "x")) == 1


def test_entropy_helper():
    assert entropy("aaaa") == 0 and entropy("abcd") == 2


def test_end_to_end_fingerprint_to_finding(policy, client, transport):
    transport.add("https://example.com/", headers={"Content-Type": "text/html"}, body='<title>x</title><script src="/main.js"></script>')
    transport.add("https://example.com/main.js", headers={"Content-Type": "application/javascript"},
                  body=f'init({{aws:"{AWS}", maps:"{GOOGLE}"}})')
    resp = client.get("https://example.com/")
    rec = {"url": "https://example.com/", "host": "example.com", "scheme": "https", "port": 443,
           "probe": build_probe(resp, "https://example.com/")}
    rec["fingerprint"] = fingerprint_service(rec, client, ScopeGate(policy), policy)
    assert {s["type"] for s in rec["fingerprint"]["secrets"]} == {"aws-access-key-id", "google-api-key"}
    store = Store(":memory:")
    findings = run_checks(CheckContext(client, store, 1, policy, rec), ("secrets",))
    by = {f.category: f for f in findings}
    assert by["secrets.aws-access-key-id"].severity == "high" and not by["secrets.aws-access-key-id"].low_signal
    assert by["secrets.google-api-key"].low_signal
    ev = store.get_evidence(by["secrets.aws-access-key-id"].evidence_ids)[0]
    assert AWS not in json.dumps(ev) and AWS[:4] in ev["response_head"]
    assert "grep -n -F 'AKIA'" in by["secrets.aws-access-key-id"].reproduction[0]
    assert "main.js" in by["secrets.aws-access-key-id"].title

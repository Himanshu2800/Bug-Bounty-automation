import pytest

from bug_bounty.scope import (PolicyError, Policy, ScopeGate, ScopeViolation, canon_path, parse_rule, parse_target)
from conftest import make_policy


@pytest.fixture
def gate():
    return ScopeGate(make_policy())


@pytest.mark.parametrize("target", [
    "example.com", "https://example.com/", "http://sub.example.com/x", "https://a.b.example.com/",
    "https://api.partner.io/v1/users", "https://api.partner.io/v1/", "203.0.113.10", "http://203.0.113.10/x",
])
def test_in_scope(gate, target):
    assert gate.check(target).allowed, gate.check(target).reason


@pytest.mark.parametrize("target,why", [
    ("evil.com", "no in-scope"),
    ("https://example.com.evil.com/", "no in-scope"),
    ("https://notexample.com/", "no in-scope"),
    ("https://admin.example.com/", "out-of-scope"),
    ("https://x.internal.example.com/", "out-of-scope"),
    ("https://www.example.com/logout", "out-of-scope"),
    ("https://www.example.com/logout/now", "out-of-scope"),
    ("https://api.partner.io/v2/users", "no in-scope"),
    ("https://api.partner.io/", "no in-scope"),
    ("https://www.partner.io/v1/x", "no in-scope"),
    ("203.0.113.201", "out-of-scope"),
    ("198.51.100.1", "no in-scope"),
    ("https://example.com:8443/", "no in-scope"),          # port not allowed by default
    ("ftp://example.com/", "unsupported scheme"),
])
def test_out_of_scope(gate, target, why):
    d = gate.check(target)
    assert not d.allowed
    assert why in d.reason


def test_path_traversal_and_encoding_cannot_escape(gate):
    assert not gate.check_url("https://api.partner.io/v1/../v2/x").allowed
    assert not gate.check_url("https://api.partner.io/v1/%2e%2e/v2/x").allowed
    assert not gate.check_url("https://api.partner.io/v1/%252e%252e/v2/x").allowed
    # deny rules also see the canonical path
    assert not gate.check_url("https://www.example.com/a/../logout").allowed
    assert not gate.check_url("https://www.example.com//logout").allowed
    assert not gate.check_url("https://www.example.com/LOGOUT").allowed


@pytest.mark.parametrize("url", [
    "https://example.com@evil.com/", "https://evil.com\\@example.com/", "https://example.com\t.evil.com/",
    "https://exa mple.com/", "https://example.com%00.evil.com/", "https://[::1]/",
])
def test_parser_confusion_rejected(gate, url):
    assert not gate.check_url(url).allowed


def test_trailing_dot_and_case_normalised(gate):
    assert gate.check("EXAMPLE.com.").allowed
    assert not gate.check("ADMIN.Example.com.").allowed


def test_host_only_with_path_restricted_rule():
    g = ScopeGate(make_policy())
    # host-level admission: partner host is partly in scope
    assert g.check_host("api.partner.io").allowed
    # but only the allowed path may be requested
    assert not g.check_url("https://api.partner.io/other").allowed


def test_ip_checks(gate):
    assert gate.check_ip("93.184.216.34").allowed
    assert not gate.check_ip("127.0.0.1").allowed
    assert not gate.check_ip("10.1.2.3").allowed
    assert not gate.check_ip("169.254.169.254").allowed          # cloud metadata
    assert not gate.check_ip("::1").allowed
    assert not gate.check_ip("::ffff:127.0.0.1").allowed          # v4-mapped loopback
    assert not gate.check_ip("203.0.113.201").allowed             # excluded range
    assert gate.check_ip("203.0.113.5").allowed


def test_explicit_private_range_is_allowed():
    g = ScopeGate(make_policy(in_scope=["10.0.0.0/8"]))
    assert g.check_ip("10.1.2.3").allowed
    assert not g.check_ip("192.168.1.1").allowed


@pytest.mark.parametrize("bad", ["*", "*.com", "*.co", "", "http://user@example.com", "gopher://x.com", "[::1]"])
def test_bad_in_scope_rules_rejected(bad):
    with pytest.raises(PolicyError):
        parse_rule(bad)


def test_broad_deny_is_fine():
    assert parse_rule("*.com", deny=True)


def test_policy_fails_closed():
    base = {"program": "p", "in_scope": ["example.com"]}
    Policy.from_dict(base)
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "in_scope": []})
    with pytest.raises(PolicyError):
        Policy.from_dict({"program": "p"})
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "out_of_scoep": ["x.example.com"]})        # typo
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "allowed_methods": ["GET", "POST"]})       # read-only platform
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "headers": {"Host": "evil.com"}})
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "headers": {"X-A": "a\r\nX-B: b"}})
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "probe_ports": [8080]})
    for h in ("Authorization", "cookie", "Proxy-Authorization"):               # crawler must not spray credentials
        with pytest.raises(PolicyError):
            Policy.from_dict({**base, "headers": {h: "x"}})
    with pytest.raises(PolicyError):
        Policy.from_dict({**base, "user_agent": "a\r\nX-Evil: 1"})


def test_roots_and_seeds():
    p = make_policy()
    assert p.wildcard_roots() == ["example.com"]
    assert "example.com" in p.seed_hosts()


def test_canon_path():
    assert canon_path("/a/b/../c") == "/a/c"
    assert canon_path("//a///b/") == "/a/b/"
    assert canon_path("/%2e%2e/x") == "/x"
    assert canon_path(None) == "/"


def test_parse_target_pieces():
    t = parse_target("https://Example.COM:8443/a/b?x=1#frag")
    assert (t.scheme, t.host, t.port, t.path, t.query) == ("https", "example.com", 8443, "/a/b", "x=1")
    with pytest.raises(ScopeViolation):
        parse_target("https://:443/")


def test_ip_rules_seed_hosts():
    p = make_policy(in_scope=["example.com", "198.51.100.7", "203.0.113.0/29"], out_of_scope=["203.0.113.2"])
    seeds = p.seed_hosts()
    assert "198.51.100.7" in seeds and not any(s.startswith("203.0.113.") for s in seeds)      # ranges are opt-in
    p = make_policy(in_scope=["203.0.113.0/29"], out_of_scope=["203.0.113.2"], expand_cidr_limit=16)
    assert p.seed_hosts() == [f"203.0.113.{i}" for i in range(1, 7)]
    g = ScopeGate(p)
    assert not g.check_host("203.0.113.2").allowed and g.check_host("203.0.113.3").allowed


@pytest.mark.parametrize("url", [
    "https://evil.com#@example.com/", "https://evil.com/?.example.com", "https://evil.com/@example.com",
    "https://example.com.evil.com/", "https://evil.com/.example.com", "https://xn--exmple-cua.com/",
    "https://exаmple.com/", "http://2130706433/", "https://example.com:443@evil.com/", "https://evil.com:80/example.com",
])
def test_more_host_confusion_variants_are_denied(gate, url):
    assert not gate.check_url(url).allowed


def test_request_target_matches_what_was_validated(gate):
    t = parse_target("https://example.com?@evil.com/")
    assert t.host == "example.com" and gate.check_url("https://example.com?@evil.com/").allowed   # connects to example.com
    t = parse_target("https://example.com\u3002com/")                                              # ideographic full stop
    assert t.host == "example.com.com" or t.host == "example.com"

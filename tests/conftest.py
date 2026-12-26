import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bug_bounty.client import RateLimiter, ScopedClient  # noqa: E402
from bug_bounty.scope import Policy  # noqa: E402
from bug_bounty.testing import FakeResolver, FakeTransport  # noqa: E402

PUBLIC_IP = "93.184.216.34"


def make_policy(**over) -> Policy:
    d = {
        "program": "Example Program",
        "in_scope": ["example.com", "*.example.com", "https://api.partner.io/v1/*", "203.0.113.0/24"],
        "out_of_scope": ["admin.example.com", "*.internal.example.com", "https://www.example.com/logout*",
                         "203.0.113.200/29"],
        "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000, "max_concurrency": 2},
        "headers": {"X-Bug-Bounty": "researcher"},
    }
    d.update(over)
    return Policy.from_dict(d)


@pytest.fixture
def policy():
    return make_policy()


@pytest.fixture
def transport():
    return FakeTransport()


@pytest.fixture
def resolver():
    return FakeResolver(default_ip=PUBLIC_IP)


@pytest.fixture
def audit_log():
    return []


@pytest.fixture
def client(policy, transport, resolver, audit_log):
    return ScopedClient(policy, transport=transport, resolver=resolver, audit=audit_log.append,
                        limiter=RateLimiter(1000, 1000))

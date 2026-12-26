"""Subdomain takeover detection.

For every in-scope host: follow the CNAME chain, and if it points at a third-party service,
(a) report a dangling target (NXDOMAIN) or (b) fetch the host through ScopedClient and look for
the provider's "unclaimed" page. DNS lookups for the provider's domain are plain resolver
queries; the only traffic to the host itself goes through the scope gate.

Nothing is ever registered or claimed. Output is a lead; verify claimability manually.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .client import Resolver, ScopedClient
from .models import Finding
from .scope import ScopeGate, ScopeViolation
from .store import Store
from .transport import RequestError
from .util import redact_secrets, snippet


@dataclass(frozen=True)
class Provider:
    name: str
    cname: re.Pattern
    unclaimed: re.Pattern | None      # body signature of an unclaimed resource; None = NXDOMAIN is the only signal


def _p(name: str, cname: str, sig: str | None = None) -> Provider:
    return Provider(name, re.compile(cname, re.I), re.compile(sig, re.I) if sig else None)


PROVIDERS = [
    _p("GitHub Pages", r"\.github\.io$", r"there isn't a github pages site here"),
    _p("Heroku", r"\.herokuapp\.com$|\.herokudns\.com$", r"no such app|herokucdn\.com/error-pages/no-such-app"),
    _p("Amazon S3", r"\.s3[.-][a-z0-9.-]*amazonaws\.com$|\.s3\.amazonaws\.com$", r"NoSuchBucket|the specified bucket does not exist"),
    _p("AWS Elastic Beanstalk", r"\.elasticbeanstalk\.com$"),
    _p("Azure Web Apps", r"\.azurewebsites\.net$"),
    _p("Azure Cloud Services", r"\.cloudapp\.net$|\.cloudapp\.azure\.com$"),
    _p("Azure Traffic Manager", r"\.trafficmanager\.net$"),
    _p("Azure Blob Storage", r"\.blob\.core\.windows\.net$"),
    _p("Azure Front Door/CDN", r"\.azureedge\.net$|\.azurefd\.net$"),
    _p("Shopify", r"\.myshopify\.com$", r"sorry, this shop is currently unavailable"),
    _p("Bitbucket", r"\.bitbucket\.io$", r"repository not found"),
    _p("Zendesk", r"\.zendesk\.com$", r"help center closed|this help center no longer exists"),
    _p("Fastly", r"\.fastly\.net$", r"fastly error: unknown domain"),
    _p("Surge.sh", r"\.surge\.sh$", r"project not found"),
    _p("Pantheon", r"\.pantheonsite\.io$", r"404 error unknown site|the gods are wise"),
    _p("Ghost", r"\.ghost\.io$", r"the thing you were looking for is no longer here"),
    _p("Tumblr", r"domains\.tumblr\.com$", r"whatever you were looking for doesn't currently exist at this address"),
    _p("Readme.io", r"\.readme\.io$", r"project doesnt exist"),
    _p("Vercel", r"\.vercel\.app$|cname\.vercel-dns\.com$", r"the deployment could not be found|deployment_not_found"),
    _p("Netlify", r"\.netlify\.(?:app|com)$", r"not found - request id"),
    _p("Freshdesk", r"\.freshdesk\.com$", r"there is no helpdesk here|may be this is still fresh"),
    _p("HelpJuice", r"\.helpjuice\.com$", r"we could not find what you're looking for"),
    _p("Unbounce", r"\.unbouncepages\.com$", r"the requested url was not found on this server"),
    _p("WordPress.com", r"\.wordpress\.com$", r"do you want to register"),
    _p("Cargo", r"\.cargocollective\.com$", r"404 not found.*cargo"),
]


def supported(resolver) -> bool:
    """CNAME lookups need dnspython for the real resolver; test doubles just implement cname_chain."""
    if not hasattr(resolver, "cname_chain"):
        return False
    if isinstance(resolver, Resolver):
        try:
            import dns.resolver  # noqa: F401
        except ImportError:
            return False
    return True


def provider_for(chain: list[str]) -> Provider | None:
    for name in reversed(chain):                    # prefer the final target
        for prov in PROVIDERS:
            if prov.cname.search(name):
                return prov
    return None


def _dns_evidence(store: Store, run_id: int, host: str, chain: list[str], note: str) -> int:
    return store.add_evidence(run_id, "takeover", host, "DNS", f"CNAME chain for {host}", None,
                              " -> ".join([host] + chain), note)


def analyze_host(host: str, client: ScopedClient, gate: ScopeGate, store: Store, run_id: int) -> list[Finding]:
    """Returns at most one finding for the host. Raises RequestError only on DNS failures."""
    resolver = client.resolver
    chain = resolver.cname_chain(host) if hasattr(resolver, "cname_chain") else None
    if not chain:
        return []
    target = chain[-1]
    prov = provider_for(chain)
    base = dict(host=host, asset=f"https://{host}/")
    repro = [f"dig +short CNAME {host}", f"dig {target} A"]

    if not resolver.resolves(target):
        who = prov.name if prov else "unknown provider"
        ev = _dns_evidence(store, run_id, host, chain, f"{target} returned NXDOMAIN. Provider match: {who}.")
        return [Finding(
            category="takeover.dangling-cname", severity="high" if prov else "medium",
            confidence="medium" if prov else "low",
            title=f"Dangling CNAME: {host} -> {target}" + (f" ({prov.name})" if prov else ""),
            detail=f"{host} has a CNAME chain ending at {target}, which does not exist (NXDOMAIN). "
                   + ("If the provider lets anyone register that name, the subdomain can be taken over."
                      if prov else "Only exploitable if that name can be registered with whoever operates it."),
            key_detail=f"{prov.name if prov else 'unknown'}|{target}", evidence_ids=[ev], reproduction=repro, **base)]

    if prov is None or prov.unclaimed is None:
        return []
    for scheme in ("https", "http"):
        try:
            resp = client.get(f"{scheme}://{host}/", follow_redirects=False)
        except (ScopeViolation, RequestError):
            continue
        if prov.unclaimed.search(resp.text):
            ev = store.add_evidence(run_id, "takeover", resp.url, "GET", resp.request_text, resp.status,
                                    redact_secrets(resp.header_block()), redact_secrets(snippet(resp.text, 600)))
            dns_ev = _dns_evidence(store, run_id, host, chain, f"{target} resolves; provider page reports an unclaimed resource.")
            return [Finding(
                category="takeover.unclaimed-service", severity="high", confidence="high",
                title=f"Possible subdomain takeover ({prov.name}): {host}",
                detail=f"{host} -> {target} serves {prov.name}'s 'unclaimed resource' page. Check whether the resource name "
                       "can be registered. Do not claim it unless the program explicitly permits that; a screenshot of the DNS "
                       "records and the provider page is the usual proof.",
                key_detail=f"{prov.name}|{target}", evidence_ids=[dns_ev, ev],
                reproduction=repro + [f"curl -sS -i {scheme}://{host}/"], **base)]
    return []

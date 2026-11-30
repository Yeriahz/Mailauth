"""
mailauth/dns_client.py - the only module in the package that talks to the
network, and the only one that imports dnspython.

Responsibilities:
  - turn every dnspython failure mode into an explicit QueryStatus rather than
    an exception or an empty list, because "no record" and "the resolver timed
    out" must never be scored the same way
  - normalise rdata into plain strings so responses are JSON-serialisable and
    can be cached, replayed and diffed
  - honour record TTLs so re-running the same prospect list does not re-query
    everything
  - report whether the recursive resolver marked the answer as DNSSEC
    authenticated
  - keep every answer a run receives as an Observation (RecordingResolver), so
    each finding can cite the answers it rests on
  - ask a domain's own nameservers directly for the --verify pass
    (DnsAuthoritativeTransport); the judgement about what their answers mean
    lives in verify.py, which never touches the network
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from .models import VERIFY_AREA, Observation, QueryStatus

try:
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
except ImportError:  # pragma: no cover - exercised only on a broken install
    raise SystemExit(
        "dnspython is required.  Install it with:  python -m pip install dnspython"
    ) from None


# TTL floor and ceiling for the cache. A domain publishing a five second TTL
# should not force a re-query on every row of a batch, and one publishing a
# thirty day TTL should not pin a stale answer for a month.
MIN_CACHE_TTL = 60
MAX_CACHE_TTL = 86_400

# TTL applied to answers that carry none of their own (NXDOMAIN, empty answers).
NEGATIVE_TTL = 300


@dataclass(frozen=True)
class DnsResponse:
    """One resolved query, with the reason behind an empty result preserved."""

    name: str
    rdtype: str
    status: QueryStatus
    values: list[str] = field(default_factory=list)
    ttl: int = NEGATIVE_TTL
    authenticated: bool = False
    error: str | None = None

    def __bool__(self) -> bool:
        return bool(self.values)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rdtype": self.rdtype,
            "status": str(self.status),
            "values": list(self.values),
            "ttl": self.ttl,
            "authenticated": self.authenticated,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DnsResponse:
        return cls(
            name=str(data["name"]),
            rdtype=str(data["rdtype"]),
            status=QueryStatus(data["status"]),
            values=[str(v) for v in data.get("values", [])],
            ttl=int(data.get("ttl", NEGATIVE_TTL)),
            authenticated=bool(data.get("authenticated", False)),
            error=data.get("error"),
        )


class Resolver(Protocol):
    """The surface every check depends on.

    Checks are written against this, never against dnspython, so the entire
    suite can run offline against a dict-backed fake. The typed conveniences are
    part of the contract rather than helpers on the concrete class, because the
    checks call them and any stand-in has to provide them.
    """

    @property
    def server(self) -> str: ...

    def query(self, name: str, rdtype: str) -> DnsResponse: ...

    def txt(self, name: str) -> DnsResponse: ...

    def mx(self, name: str) -> DnsResponse: ...

    def cname(self, name: str) -> DnsResponse: ...


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def normalise(name: str) -> str:
    """Lower-case a DNS name and drop the trailing dot, for use as a cache key."""
    return name.strip().lower().rstrip(".")


def _rdata_to_string(rdata: Any, rdtype: str) -> str:
    """Render one rdata as the string form this package works with.

    TXT strings are concatenated with no separator, which is what RFC 7208 and
    RFC 7489 require: a long SPF or DMARC record split across several character
    strings must be rejoined before parsing, not space-joined.
    """
    if rdtype == "TXT":
        parts: list[bytes] = list(rdata.strings)
        return b"".join(parts).decode("utf-8", "replace")
    if rdtype == "MX":
        return f"{rdata.preference} {str(rdata.exchange).rstrip('.')}"
    if rdtype == "CNAME":
        return str(rdata.target).rstrip(".")
    if rdtype in ("A", "AAAA"):
        return str(rdata.address)
    return str(rdata.to_text())


def clamp_ttl(ttl: int) -> int:
    """Keep a published TTL inside the range the cache is willing to honour."""
    return max(MIN_CACHE_TTL, min(MAX_CACHE_TTL, ttl))


# ---------------------------------------------------------------------------
# client
# ---------------------------------------------------------------------------


class DnsClient:
    """Caching, retrying resolver wrapper.

    The cache is a plain in-memory dict guarded by a lock. It is deliberately
    not backed by a live SQLite handle: batch runs use a thread pool, and a
    connection shared across threads is a bug waiting to happen for no
    measurable gain at this scale. The store loads the cache in before a run and
    flushes it out after.
    """

    def __init__(
        self,
        nameservers: list[str] | None = None,
        timeout: float = 5.0,
        retries: int = 1,
        cache: dict[tuple[str, str], DnsResponse] | None = None,
        cache_enabled: bool = True,
        expiry: dict[tuple[str, str], float] | None = None,
    ) -> None:
        self._resolver = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout
        # Ask the recursive resolver to tell us whether it validated the answer.
        # Without the AD bit in the query many resolvers will not set it in the
        # response even when validation succeeded.
        self._resolver.set_flags(dns.flags.RD | dns.flags.AD)
        self._resolver.use_edns(0, dns.flags.DO, 1232)

        self._server = (nameservers or self._resolver.nameservers or ["system"])[0]
        self._retries = max(0, retries)
        self._cache: dict[tuple[str, str], DnsResponse] = dict(cache or {})
        self._expiry: dict[tuple[str, str], float] = dict(expiry or {})
        self._cache_enabled = cache_enabled
        self._lock = threading.Lock()
        self.queries_made = 0
        self.cache_hits = 0

    @property
    def server(self) -> str:
        return str(self._server)

    # -- cache plumbing ----------------------------------------------------

    def _cache_get(self, key: tuple[str, str]) -> DnsResponse | None:
        if not self._cache_enabled:
            return None
        with self._lock:
            expires = self._expiry.get(key)
            if expires is not None and expires < time.time():
                self._cache.pop(key, None)
                self._expiry.pop(key, None)
                return None
            hit = self._cache.get(key)
            if hit is not None:
                self.cache_hits += 1
            return hit

    def _cache_put(self, key: tuple[str, str], response: DnsResponse) -> None:
        with self._lock:
            self._cache[key] = response
            self._expiry[key] = time.time() + clamp_ttl(response.ttl)

    def export_cache(self) -> list[tuple[str, str, DnsResponse, float]]:
        """Snapshot the cache for persistence: (name, rdtype, response, expires_at)."""
        with self._lock:
            return [
                (name, rdtype, response, self._expiry.get((name, rdtype), 0.0))
                for (name, rdtype), response in self._cache.items()
            ]

    # -- querying ----------------------------------------------------------

    def query(self, name: str, rdtype: str) -> DnsResponse:
        """Resolve one name, returning a status rather than raising."""
        return self.query_traced(name, rdtype)[0]

    def query_traced(self, name: str, rdtype: str) -> tuple[DnsResponse, bool]:
        """As query(), also saying whether the answer came from the cache.

        An observation replayed from the cache is evidence of what the resolver
        said when it was cached, not now, and the evidence trail says which.
        """
        key = (normalise(name), rdtype.upper())
        cached = self._cache_get(key)
        if cached is not None:
            return cached, True

        response = self._resolve_with_retries(key[0], key[1])
        # Never cache a failure of our own vantage point: a timeout says nothing
        # about the domain and must not be replayed on the next run.
        if not response.status.is_our_fault:
            self._cache_put(key, response)
        return response, False

    def _resolve_with_retries(self, name: str, rdtype: str) -> DnsResponse:
        attempt = 0
        last = self._resolve_once(name, rdtype)
        while last.status.is_our_fault and attempt < self._retries:
            attempt += 1
            time.sleep(0.25 * attempt)
            last = self._resolve_once(name, rdtype)
        return last

    def _resolve_once(self, name: str, rdtype: str) -> DnsResponse:
        with self._lock:
            self.queries_made += 1
        try:
            answer = self._resolver.resolve(
                name, rdtype, raise_on_no_answer=False, search=False
            )
        except dns.resolver.NXDOMAIN:
            return DnsResponse(name, rdtype, QueryStatus.NXDOMAIN)
        except dns.resolver.NoNameservers as exc:
            return DnsResponse(name, rdtype, QueryStatus.SERVFAIL, error=str(exc)[:200])
        except dns.exception.Timeout as exc:
            return DnsResponse(name, rdtype, QueryStatus.TIMEOUT, error=str(exc)[:200])
        except dns.exception.DNSException as exc:
            # Covers malformed names (LabelTooLong, EmptyLabel) as well as
            # anything dnspython adds later. Everything here is our failure to
            # get an answer, never a statement about the domain.
            return DnsResponse(name, rdtype, QueryStatus.ERROR, error=str(exc)[:200])

        authenticated = bool(answer.response.flags & dns.flags.AD)
        if answer.rrset is None:
            return DnsResponse(
                name,
                rdtype,
                QueryStatus.EMPTY,
                ttl=NEGATIVE_TTL,
                authenticated=authenticated,
            )

        values = [_rdata_to_string(rdata, rdtype) for rdata in answer.rrset]
        return DnsResponse(
            name,
            rdtype,
            QueryStatus.OK,
            values=values,
            ttl=int(answer.rrset.ttl),
            authenticated=authenticated,
        )

    # -- typed conveniences ------------------------------------------------

    def txt(self, name: str) -> DnsResponse:
        return self.query(name, "TXT")

    def mx(self, name: str) -> DnsResponse:
        return self.query(name, "MX")

    def cname(self, name: str) -> DnsResponse:
        return self.query(name, "CNAME")


# ---------------------------------------------------------------------------
# evidence recording
# ---------------------------------------------------------------------------

# Prefixes of the supporting-record probes, which all run under one check but
# belong to separate finding areas.
_EXTRAS_AREAS = (
    ("_smtp._tls.", "TLS-RPT"),
    ("_mta-sts.", "MTA-STS"),
    ("default._bimi.", "BIMI"),
)
EXTRAS_AREA = "EXTRAS"


def utc_now() -> str:
    """A UTC timestamp at millisecond resolution, for an observation's `at`."""
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class RecordingResolver:
    """A pass-through resolver that keeps every answer as an Observation.

    It changes nothing about what the checks see: each call goes to the wrapped
    resolver's own method and its response is returned untouched. The engine
    sets `area` before each check so an observation is filed under the check
    that asked for it, which is what evidence_refs maps findings onto.

    One instance per domain. The engine creates it inside check_domain, so it is
    never shared between the threads of a batch.
    """

    def __init__(self, inner: Resolver, clock: Callable[[], str] = utc_now) -> None:
        self._inner = inner
        self._clock = clock
        self.area = ""
        self.observations: list[Observation] = []

    @property
    def server(self) -> str:
        return self._inner.server

    def _area_for(self, name: str, rdtype: str) -> str:
        if self.area != EXTRAS_AREA:
            return self.area
        if rdtype == "SOA":
            return "DNSSEC"
        for prefix, area in _EXTRAS_AREAS:
            if name.startswith(prefix):
                return area
        return self.area

    def _record(
        self, name: str, rdtype: str, response: DnsResponse, cached: bool
    ) -> DnsResponse:
        key_name, key_type = normalise(name), rdtype.upper()
        self.observations.append(
            Observation(
                index=len(self.observations),
                area=self._area_for(key_name, key_type),
                name=key_name,
                rdtype=key_type,
                server=self._inner.server,
                status=response.status,
                values=list(response.values),
                ttl=None if response.status.is_our_fault else response.ttl,
                authenticated=response.authenticated,
                error=response.error,
                at=self._clock(),
                from_cache=cached,
            )
        )
        return response

    def _ask(
        self, name: str, rdtype: str, fallback: Callable[[str], DnsResponse]
    ) -> DnsResponse:
        if isinstance(self._inner, DnsClient):
            response, cached = self._inner.query_traced(name, rdtype)
        else:
            response, cached = fallback(name), False
        return self._record(name, rdtype, response, cached)

    def query(self, name: str, rdtype: str) -> DnsResponse:
        return self._ask(name, rdtype, lambda n: self._inner.query(n, rdtype))

    def txt(self, name: str) -> DnsResponse:
        return self._ask(name, "TXT", self._inner.txt)

    def mx(self, name: str) -> DnsResponse:
        return self._ask(name, "MX", self._inner.mx)

    def cname(self, name: str) -> DnsResponse:
        return self._ask(name, "CNAME", self._inner.cname)

    def record_authoritative(self, answer: AuthAnswer) -> int:
        """File one answer from the --verify pass and return its index."""
        index = len(self.observations)
        self.observations.append(
            Observation(
                index=index,
                area=VERIFY_AREA,
                name=normalise(answer.name),
                rdtype=answer.rdtype.upper(),
                server=f"{answer.server} ({answer.address})"
                if answer.address
                else answer.server,
                status=AUTHORITATIVE_STATUS.get(answer.outcome, QueryStatus.ERROR),
                values=[answer.cname]
                if answer.cname and not answer.values
                else list(answer.values),
                ttl=answer.ttl,
                error=answer.error,
                at=self._clock(),
                aa=answer.aa,
                rcode=answer.rcode or None,
                soa_serial=answer.soa_serial,
                elapsed_ms=answer.elapsed_ms,
            )
        )
        return index

    def record_nameservers(self, found: NameserverSet, recursive_server: str) -> int:
        """File how the domain's nameservers were found, and return its index."""
        index = len(self.observations)
        self.observations.append(
            Observation(
                index=index,
                area=VERIFY_AREA,
                name=found.zone or found.queried,
                rdtype="NS",
                server=recursive_server,
                status=QueryStatus.OK if found.servers else QueryStatus.ERROR,
                values=[
                    f"{host} {' '.join(addresses)}".strip()
                    for host, addresses in found.servers
                ],
                error=found.error,
                at=self._clock(),
            )
        )
        return index


# ---------------------------------------------------------------------------
# authoritative queries (the --verify pass)
#
# What follows asks a domain's own nameservers directly, with recursion off.
# A recursive resolver's answer can be stale (a negative answer is cached for up
# to the zone's SOA minimum), filtered, or simply wrong, and asking a second
# recursive resolver does not fix any of that: both may hold the same stale
# answer. The nameservers that publish the zone are the source those resolvers
# copy from, so they are the thing to check against.
# ---------------------------------------------------------------------------

# How each authoritative outcome is filed as an Observation status. REFUSED and
# a missing address have no QueryStatus of their own; the raw rcode is kept on
# the observation, so nothing is lost by filing them as errors.
AUTHORITATIVE_STATUS: dict[str, QueryStatus] = {
    "answer": QueryStatus.OK,
    "cname": QueryStatus.OK,
    "nodata": QueryStatus.EMPTY,
    "nxdomain": QueryStatus.NXDOMAIN,
    "referral": QueryStatus.EMPTY,
    "servfail": QueryStatus.SERVFAIL,
    "timeout": QueryStatus.TIMEOUT,
    "refused": QueryStatus.ERROR,
    "error": QueryStatus.ERROR,
}


@dataclass(frozen=True)
class AuthAnswer:
    """What one nameserver said when asked directly, with recursion off.

    `outcome` is one of: answer (records of the type asked for), cname (an alias
    at the name, nothing of the type asked for), nodata (the name exists with no
    records of that type), nxdomain, referral (the server pointed elsewhere
    rather than answering), refused, servfail, timeout, error.
    """

    server: str
    address: str
    name: str
    rdtype: str
    outcome: str
    aa: bool = False
    values: list[str] = field(default_factory=list)
    cname: str | None = None
    rcode: str = ""
    soa_serial: int | None = None
    ttl: int | None = None
    elapsed_ms: float | None = None
    error: str | None = None


@dataclass(frozen=True)
class NameserverSet:
    """The nameservers found for the zone holding `queried`, with their addresses."""

    queried: str
    zone: str | None
    servers: list[tuple[str, list[str]]] = field(default_factory=list)
    error: str | None = None


class AuthoritativeTransport(Protocol):
    """The network surface of the --verify pass. Tests supply a fake."""

    @property
    def recursive_server(self) -> str: ...

    def zone_of(self, name: str) -> str | None: ...

    def nameservers(self, zone: str) -> NameserverSet: ...

    def ask(self, server: str, address: str, name: str, rdtype: str) -> AuthAnswer: ...


def interpret_authoritative_response(
    server: str,
    address: str,
    name: str,
    rdtype: str,
    response: Any,
    elapsed_ms: float | None = None,
) -> AuthAnswer:
    """Turn one direct response into an AuthAnswer.

    Separate from the transport so it can be tested offline against messages
    built with dnspython, without a socket.
    """
    rcode = response.rcode()
    rcode_text = str(dns.rcode.to_text(rcode))
    aa = bool(response.flags & dns.flags.AA)
    soa_serial: int | None = None
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.SOA and len(rrset):
            soa_serial = int(rrset[0].serial)
            break

    def make(outcome: str, **extra: Any) -> AuthAnswer:
        return AuthAnswer(
            server=server,
            address=address,
            name=normalise(name),
            rdtype=rdtype.upper(),
            outcome=outcome,
            aa=aa,
            rcode=rcode_text,
            soa_serial=soa_serial,
            elapsed_ms=elapsed_ms,
            **extra,
        )

    if rcode == dns.rcode.NXDOMAIN:
        return make("nxdomain")
    if rcode == dns.rcode.REFUSED:
        return make("refused")
    if rcode == dns.rcode.SERVFAIL:
        return make("servfail")
    if rcode != dns.rcode.NOERROR:
        return make("error", error=f"unexpected response code {rcode_text}")

    qname = dns.name.from_text(normalise(name) + ".")
    wanted = dns.rdatatype.from_text(rdtype.upper())
    values: list[str] = []
    cname: str | None = None
    ttl: int | None = None
    for rrset in response.answer:
        if rrset.name != qname:
            continue
        if rrset.rdtype == wanted:
            values = [_rdata_to_string(rdata, rdtype.upper()) for rdata in rrset]
            ttl = int(rrset.ttl)
        elif rrset.rdtype == dns.rdatatype.CNAME and len(rrset):
            cname = normalise(str(rrset[0].target))
            ttl = int(rrset.ttl)
    if values:
        return make("answer", values=values, ttl=ttl)
    if cname:
        return make("cname", cname=cname, ttl=ttl)
    if not aa and any(rrset.rdtype == dns.rdatatype.NS for rrset in response.authority):
        return make("referral")
    return make("nodata")


class DnsAuthoritativeTransport:
    """Finds a zone's nameservers through the resolver, then asks them directly."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 5.0) -> None:
        self._resolver = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout
        self._timeout = timeout
        self._server = (nameservers or self._resolver.nameservers or ["system"])[0]

    @property
    def recursive_server(self) -> str:
        return str(self._server)

    def zone_of(self, name: str) -> str | None:
        try:
            zone = dns.resolver.zone_for_name(
                normalise(name) + ".", resolver=self._resolver
            )
        except (dns.exception.DNSException, ValueError):
            return None
        return normalise(str(zone))

    def nameservers(self, zone: str) -> NameserverSet:
        try:
            answer = self._resolver.resolve(
                zone, "NS", raise_on_no_answer=False, search=False
            )
        except dns.exception.DNSException as exc:
            return NameserverSet(queried=zone, zone=zone, error=str(exc)[:200])
        hosts = sorted({normalise(str(rdata.target)) for rdata in answer.rrset or []})
        servers: list[tuple[str, list[str]]] = []
        for host in hosts:
            addresses: list[str] = []
            for rdtype in ("A", "AAAA"):
                try:
                    found = self._resolver.resolve(
                        host, rdtype, raise_on_no_answer=False, search=False
                    )
                except dns.exception.DNSException:
                    continue
                addresses.extend(str(rdata.address) for rdata in found.rrset or [])
            servers.append((host, addresses))
        return NameserverSet(queried=zone, zone=zone, servers=servers)

    def ask(self, server: str, address: str, name: str, rdtype: str) -> AuthAnswer:
        query = dns.message.make_query(normalise(name) + ".", rdtype.upper())
        query.flags &= ~dns.flags.RD
        started = time.monotonic()
        try:
            response, _ = dns.query.udp_with_fallback(query, address, timeout=self._timeout)
        except dns.exception.Timeout as exc:
            return AuthAnswer(
                server,
                address,
                normalise(name),
                rdtype.upper(),
                "timeout",
                elapsed_ms=(time.monotonic() - started) * 1000,
                error=str(exc)[:200],
            )
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            return AuthAnswer(
                server,
                address,
                normalise(name),
                rdtype.upper(),
                "error",
                elapsed_ms=(time.monotonic() - started) * 1000,
                error=str(exc)[:200],
            )
        return interpret_authoritative_response(
            server, address, name, rdtype, response, (time.monotonic() - started) * 1000
        )


def prefixed(record_prefix: str, domain: str) -> str:
    """Build an underscore-prefixed name, e.g. ("_dmarc", "example.com") -> _dmarc.example.com."""
    return f"{record_prefix}.{normalise(domain)}"

"""
mailauth/models.py - the data model shared by every check, the scorer, the
store and the report renderer.

Everything here is a frozen dataclass with a to_dict() that produces plain JSON
types. Nothing in this module performs I/O or imports dnspython, which is what
lets the whole test suite run offline against constructed values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """How much a finding matters, independent of its numeric weight."""

    CRITICAL = "critical"
    WARNING = "warning"
    OK = "ok"
    INFO = "info"


class Confidence(StrEnum):
    """How certain we are that the finding reflects reality.

    Separate from weight on purpose. "No DMARC record" is HIGH: absence in DNS
    is absence. "No DKIM key on the selectors tried" is LOW: selectors cannot be
    enumerated from outside, so a miss is suggestive and never proof.
    """

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class QueryStatus(StrEnum):
    """Why a DNS query returned what it did.

    Distinguishing these matters: NXDOMAIN and EMPTY are answers that count
    toward the SPF void-lookup limit, while TIMEOUT and SERVFAIL are failures of
    our own vantage point and must never be scored as a finding about the
    domain.
    """

    OK = "ok"
    NXDOMAIN = "nxdomain"
    EMPTY = "empty"
    TIMEOUT = "timeout"
    SERVFAIL = "servfail"
    ERROR = "error"

    @property
    def is_void(self) -> bool:
        """True for the two statuses RFC 7208 counts as a void lookup."""
        return self in (QueryStatus.NXDOMAIN, QueryStatus.EMPTY)

    @property
    def is_our_fault(self) -> bool:
        """True when the query failed for reasons that say nothing about the domain."""
        return self in (QueryStatus.TIMEOUT, QueryStatus.SERVFAIL, QueryStatus.ERROR)


class Posture(StrEnum):
    """What kind of domain this is, which decides how it should be read.

    A parked domain with no MX and no SPF is a different conversation from a
    live firm with no authentication, even though both publish nothing. Keeping
    them apart stops parked domains crowding the top of a worklist.
    """

    SENDING = "sending"
    NON_SENDING = "non-sending"
    UNRESOLVED = "unresolved"


# Findings that make SPF evaluation fail outright (RFC 7208): several records
# (4.5), more than 10 lookups (4.6.4), more than 2 void lookups (4.6.4, SHOULD),
# a syntax error, an include loop (which exhausts the lookup limit), and an
# include whose target publishes several records or none at all (5.2).
SPF_PERMERROR_CODES = frozenset(
    {
        "spf.multiple_records",
        "spf.lookup_limit_exceeded",
        "spf.void_limit_exceeded",
        "spf.syntax_error",
        "spf.include_loop",
        "spf.nested_multiple",
        "spf.unresolved_include",
    }
)

DMARC_POLICIES = ("none", "quarantine", "reject")

# RFC 9989 section 4.7: with t=y, receivers apply one step less.
_TEST_MODE_STEP_DOWN = {"reject": "quarantine", "quarantine": "none", "none": "none"}

# mailto:local@host, with the RFC 7489 size suffix tolerated (RFC 9989 dropped
# it from the grammar, and a record that still carries it is common).
_VALID_RUA_RE = re.compile(
    r"^mailto:[^@\s!,;]+@[^@\s!,;]+\.[^@\s!,;]+(?:![0-9]+[kmgt]?)?$", re.IGNORECASE
)

# Findings whose sentence asserts that no DKIM key exists. A partial sweep can
# score them; it cannot state them. See DomainResult.stated_findings.
DKIM_ABSENCE_CODES = frozenset(
    {"dkim.none_found", "combo.enforcing_without_dkim", "combo.no_authentication_at_all"}
)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.WARNING: 1,
    Severity.OK: 2,
    Severity.INFO: 3,
}

SEVERITY_MARK: dict[Severity, str] = {
    Severity.CRITICAL: "[!!]",
    Severity.WARNING: "[! ]",
    Severity.OK: "[ok]",
    Severity.INFO: "[ i]",
}


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One observation about what a domain publishes.

    `code` is the stable identifier that ties a check to its weight in
    weights.toml, to its row in the store, and to its entry in a diff. Titles
    and details are prose and may be reworded freely; codes are versioned and
    only change alongside a CHANGELOG entry.
    """

    code: str
    area: str
    severity: Severity
    confidence: Confidence
    title: str
    detail: str = ""
    evidence: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "area": self.area,
            "severity": str(self.severity),
            "confidence": str(self.confidence),
            "title": self.title,
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }


# ---------------------------------------------------------------------------
# per-check results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MxTarget:
    """One MX host and what public DNS says about it."""

    preference: int
    host: str
    resolves: bool = False
    is_cname: bool = False
    cname_target: str | None = None
    has_a: bool = False
    has_aaaa: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "preference": self.preference,
            "host": self.host,
            "resolves": self.resolves,
            "is_cname": self.is_cname,
            "cname_target": self.cname_target,
            "has_a": self.has_a,
            "has_aaaa": self.has_aaaa,
        }


@dataclass(frozen=True)
class MxResult:
    targets: list[MxTarget] = field(default_factory=list)
    provider: str | None = None
    null_mx: bool = False
    status: QueryStatus = QueryStatus.EMPTY
    findings: list[Finding] = field(default_factory=list)

    @property
    def hosts(self) -> list[str]:
        return [t.host for t in self.targets]

    def to_dict(self) -> dict[str, Any]:
        return {
            "targets": [t.to_dict() for t in self.targets],
            "provider": self.provider,
            "null_mx": self.null_mx,
            "status": str(self.status),
        }


@dataclass(frozen=True)
class SpfTerm:
    """One parsed term from an SPF record."""

    raw: str
    qualifier: str
    mechanism: str
    value: str
    cidr4: int | None = None
    cidr6: int | None = None
    is_modifier: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "qualifier": self.qualifier,
            "mechanism": self.mechanism,
            "value": self.value,
            "cidr4": self.cidr4,
            "cidr6": self.cidr6,
            "is_modifier": self.is_modifier,
        }


@dataclass(frozen=True)
class SpfResult:
    records: list[str] = field(default_factory=list)
    terms: list[SpfTerm] = field(default_factory=list)
    lookups: int = 0
    void_lookups: int = 0
    all_qualifier: str | None = None
    chain: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def present(self) -> bool:
        return len(self.records) == 1

    @property
    def lookups_complete(self) -> bool:
        """False when an include could not be read, so `lookups` is only a floor."""
        return not any(f.code == "spf.include_unreachable" for f in self.findings)

    @property
    def permerror(self) -> bool | None:
        """Whether evaluating this record ends in permerror (RFC 7208).

        True when a finding that forces permerror is present, which an
        unreadable include cannot undo. None when none was seen but an include
        could not be read, so the walk is incomplete. A domain with no SPF
        record has no permerror: its result is "none", reported elsewhere.
        """
        if not self.records:
            return False
        if any(f.code in SPF_PERMERROR_CODES for f in self.findings):
            return True
        return None if not self.lookups_complete else False

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": list(self.records),
            "record_count": len(self.records),
            "terms": [t.to_dict() for t in self.terms],
            "dns_lookups": self.lookups,
            "void_lookups": self.void_lookups,
            "all_qualifier": self.all_qualifier,
            "include_chain": list(self.chain),
        }


@dataclass(frozen=True)
class ReportingAuthorization:
    """An external rua/ruf destination and whether it authorizes these reports.

    RFC 7489 section 7.1: when a DMARC report address is at a different domain,
    that domain must publish
    `<reporting-domain>._report._dmarc.<destination>` before any receiver will
    send reports there. Missing it is a silent, invisible failure - the policy
    looks configured and no report ever arrives.
    """

    uri: str
    destination: str
    authorized: bool | None = None
    record: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "destination": self.destination,
            "authorized": self.authorized,
            "record": self.record,
        }


@dataclass(frozen=True)
class DmarcResult:
    record: str | None = None
    record_count: int = 0
    tags: dict[str, str] = field(default_factory=dict)
    external: list[ReportingAuthorization] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def policy(self) -> str:
        return self.tags.get("p", "").lower()

    @property
    def policy_test_mode(self) -> bool:
        """Whether the record sets t=y, the RFC 9989 policy test mode tag.

        Case is folded and surrounding whitespace stripped at the read site, the
        way every other consumed tag value is handled: the parser preserves
        tag-value case, so a comparison against a bare "y" would miss t=Y.

        True only for exactly "y". Absent, empty, "n", "maybe" and near-misses
        such as "yes" are all False.
        """
        return self.tags.get("t", "").strip().lower() == "y"

    @property
    def subdomain_policy(self) -> str:
        return self.tags.get("sp", "").lower()

    # -- effective policy (RFC 9989 section 4.7) ---------------------------
    #
    # What a receiver implementing RFC 9989 applies to failing mail, as opposed
    # to what the record publishes. Read as the protection a domain can count
    # on: receivers still on RFC 7489 ignore t and apply the published policy,
    # which is never weaker, so this is the floor across both classes.
    #
    #   t=y            reject -> quarantine, quarantine -> none, none unchanged;
    #                  the same step-down applies to sp and np
    #   p missing      treated as p=none (4.7)
    #   p invalid      p=none if rua holds a valid URI, else no DMARC
    #                  processing at all (4.10.1)
    #   several records, or no record: no DMARC processing

    @property
    def has_valid_rua(self) -> bool:
        """Whether rua holds at least one syntactically valid mailto: URI."""
        return any(
            _VALID_RUA_RE.match(uri.strip()) for uri in self.tags.get("rua", "").split(",")
        )

    def _published_base(self) -> str:
        """The p policy before test mode is applied, or "absent"."""
        if self.record is None or self.record_count > 1:
            return "absent"
        if "p" not in self.tags:
            return "none"
        if self.policy in DMARC_POLICIES:
            return self.policy
        return "none" if self.has_valid_rua else "absent"

    def _stepped(self, base: str) -> str:
        if base == "absent" or not self.policy_test_mode:
            return base
        return _TEST_MODE_STEP_DOWN[base]

    @property
    def effective_policy(self) -> str:
        """none, quarantine, reject, or absent (no DMARC processing)."""
        return self._stepped(self._published_base())

    @property
    def effective_subdomain_policy(self) -> str:
        """The effective policy for existing subdomains: sp, else p."""
        base = self._published_base()
        if base == "absent":
            return base
        sp = self.subdomain_policy
        return self._stepped(sp if sp in DMARC_POLICIES else base)

    @property
    def effective_nonexistent_policy(self) -> str:
        """The effective policy for subdomains that do not exist: np, else sp, else p."""
        base = self._published_base()
        if base == "absent":
            return base
        np = self.tags.get("np", "").lower()
        sp = self.subdomain_policy
        if np in DMARC_POLICIES:
            chosen = np
        elif sp in DMARC_POLICIES:
            chosen = sp
        else:
            chosen = base
        return self._stepped(chosen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record,
            "record_count": self.record_count,
            "tags": dict(self.tags),
            "external_reporting": [e.to_dict() for e in self.external],
            "effective_policy": self.effective_policy,
        }


@dataclass(frozen=True)
class DkimKey:
    """A DKIM key found on one selector.

    `bits` is the RSA modulus length recovered from the DER key. It is None for
    ed25519 keys, for CNAME delegations we did not follow, and for keys we could
    not parse.
    """

    selector: str
    source: str  # "txt" or "cname"
    record: str | None = None
    cname_target: str | None = None
    key_type: str = "rsa"
    bits: int | None = None
    testing: bool = False
    revoked: bool = False
    # The published p= value was missing its base64 padding and we restored
    # it. Recorded rather than normalised silently: the key is usable, but
    # the record is not what the standard describes.
    padding_repaired: bool = False
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "selector": self.selector,
            "source": self.source,
            "record": self.record,
            "cname_target": self.cname_target,
            "key_type": self.key_type,
            "bits": self.bits,
            "testing": self.testing,
            "revoked": self.revoked,
            "padding_repaired": self.padding_repaired,
            "parse_error": self.parse_error,
        }


@dataclass(frozen=True)
class DkimResult:
    """The outcome of probing a list of selectors.

    `selectors_tried` is recorded in full and surfaced in every rendering of
    this result. Selectors cannot be enumerated from outside a domain, so the
    only honest statement the tool can make is which selectors were tried and
    what each returned.
    """

    selectors_tried: list[str] = field(default_factory=list)
    keys: list[DkimKey] = field(default_factory=list)
    wildcard: bool = False
    findings: list[Finding] = field(default_factory=list)
    # Selectors whose probe failed rather than answering. NXDOMAIN is an answer
    # and does not appear here; a timeout or SERVFAIL does. Without this, a
    # resolver hiccup partway through a sweep is indistinguishable from a key
    # that was withdrawn, and a repeat scan reports a key as removed.
    probe_failures: list[str] = field(default_factory=list)
    # The detected provider's own default selectors, when a provider was
    # identified. These are the only selectors that can answer "does this domain
    # sign its own mail", so whether they answered decides whether the sweep
    # learned anything - see `observed`.
    decisive_selectors: list[str] = field(default_factory=list)

    @property
    def usable_keys(self) -> list[DkimKey]:
        """Keys a receiver could actually verify a signature against.

        This is the only list that may answer "does this domain have DKIM". A
        key that fails to parse and a delegation with nothing behind it are both
        real observations, and neither one is a key.
        """
        return [
            k
            for k in self.keys
            if k.bits is not None and not k.parse_error and not k.revoked
        ]

    @property
    def unreadable_keys(self) -> list[DkimKey]:
        """Key records that were retrieved but cannot be parsed by anyone.

        The domain published something at the selector; it is malformed. The
        common cause is quote characters or truncation introduced by a DNS
        control panel when the value was pasted in.
        """
        return [k for k in self.keys if k.record is not None and k.parse_error]

    @property
    def revoked_keys(self) -> list[DkimKey]:
        return [k for k in self.keys if k.revoked]

    @property
    def delegations_without_key(self) -> list[DkimKey]:
        """Selectors whose CNAME resolves but whose target publishes no key.

        The default Microsoft 365 state once a domain is added and DKIM is never
        enabled. Worth surfacing on its own, and emphatically not a key.
        """
        return [k for k in self.keys if k.record is None and k.cname_target]

    @property
    def published_something(self) -> bool:
        """True when a key record was retrieved, whatever state it was in.

        Distinct from `any_key_found`. Used to decide whether "no key was found"
        is a fair thing to say: a domain with a malformed or revoked key did
        publish one, and telling them otherwise would be wrong.
        """
        return bool(self.usable_keys or self.unreadable_keys or self.revoked_keys)

    @property
    def observed(self) -> bool:
        """Whether this run learned anything at all about the domain's DKIM.

        False in two cases: a wildcard zone, where every probe answers and none
        of the answers mean anything, and a sweep in which every probe failed.
        Both are the absence of an observation, and nothing may be scored or
        inferred from either. Distinct from `any_key_found`, which is False both
        when we looked and found nothing and when we never got to look.
        """
        if self.wildcard:
            return False
        failed = set(self.probe_failures)
        if not failed:
            return True
        # When the provider is known, its own selectors are the only ones that
        # could have found this domain's key. If every one of them went
        # unanswered the sweep is blind, however many generic selectors returned
        # a definitive NXDOMAIN - those were never going to find a Google key on
        # a Google domain. The fraction of failed probes is the wrong measure:
        # one failure out of twenty-three is the blind case here, and
        # twenty-two out of twenty-three is the informative one.
        if self.decisive_selectors:
            return not failed.issuperset(self.decisive_selectors)
        return not (bool(self.selectors_tried) and failed.issuperset(self.selectors_tried))

    @property
    def any_key_found(self) -> bool:
        """Whether this domain has a DKIM key a receiver could use."""
        return bool(self.usable_keys)

    @property
    def can_state_absence(self) -> bool:
        """Whether "no key was found" may be said to a client.

        Stricter than `observed`, which decides what is scored. A sweep can be
        observed - the provider's own selectors answered - while other selectors
        timed out, and a key published at one of those names was never ruled out.
        Scoring keeps that sweep at low confidence; a sentence telling a client
        their mail is unsigned needs every probe answered, unless the sweep found
        a key record anyway, in which case nothing absent is being claimed.
        """
        if not self.observed:
            return False
        return self.published_something or not self.probe_failures

    def to_dict(self) -> dict[str, Any]:
        return {
            "selectors_tried": list(self.selectors_tried),
            "keys": [k.to_dict() for k in self.keys],
            "wildcard_domainkey": self.wildcard,
            # Counts are persisted so a stored run can be read back, and diffed,
            # without re-deriving the three-state split from the key list.
            "usable_key_count": len(self.usable_keys),
            "unreadable_key_count": len(self.unreadable_keys),
            "delegation_without_key_count": len(self.delegations_without_key),
            "probe_failed_selectors": list(self.probe_failures),
            # Persisted so a stored run can recompute `observed` exactly. Without
            # it a rebuilt result treats every failed probe as decisive.
            "decisive_selectors": list(self.decisive_selectors),
        }


@dataclass(frozen=True)
class RecordProbe:
    """A simple present/absent probe for a single TXT record type."""

    name: str
    present: bool = False
    record: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    status: QueryStatus = QueryStatus.EMPTY

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "record": self.record,
            "tags": dict(self.tags),
            "status": str(self.status),
        }


@dataclass(frozen=True)
class MtaStsResult:
    """MTA-STS state.

    The DNS half is passive and always runs. `policy_fetched` is only ever True
    when --active was given, because fetching the policy file connects to a host
    the assessed domain operates.
    """

    dns: RecordProbe = field(default_factory=lambda: RecordProbe(name="_mta-sts"))
    policy_fetched: bool = False
    policy_mode: str | None = None
    policy_max_age: int | None = None
    policy_mx: list[str] = field(default_factory=list)
    policy_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dns": self.dns.to_dict(),
            "policy_fetched": self.policy_fetched,
            "policy_mode": self.policy_mode,
            "policy_max_age": self.policy_max_age,
            "policy_mx": list(self.policy_mx),
            "policy_error": self.policy_error,
        }


@dataclass(frozen=True)
class ExtrasResult:
    tlsrpt: RecordProbe = field(default_factory=lambda: RecordProbe(name="_smtp._tls"))
    mtasts: MtaStsResult = field(default_factory=MtaStsResult)
    bimi: RecordProbe = field(default_factory=lambda: RecordProbe(name="default._bimi"))
    dnssec: bool | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tlsrpt": self.tlsrpt.to_dict(),
            "mta_sts": self.mtasts.to_dict(),
            "bimi": self.bimi.to_dict(),
            "dnssec_authenticated": self.dnssec,
        }


# ---------------------------------------------------------------------------
# evidence
#
# Every DNS answer a run receives is kept, in the order it arrived, so that a
# finding can be traced back to exactly the answers it was built from. A claim
# made about someone's records has to survive the question "how do you know".
# ---------------------------------------------------------------------------

# The area an observation is filed under is the check that asked for it, with
# the supporting-record probes split out by name so each lands under the area
# its findings use. Observations made by the --verify pass are filed under
# VERIFY_AREA and reach a finding through its NameVerification instead.
VERIFY_AREA = "VERIFY"
EVIDENCE_AREAS = ("SPF", "DMARC", "DKIM", "MX", "TLS-RPT", "MTA-STS", "BIMI", "DNSSEC")

# Interaction findings read more than one check, so their evidence is the union
# of those checks' observations. Kept in step with engine.interaction_findings:
# a combo code missing from this table falls back to every area, which
# over-cites rather than under-cites.
COMBINED_EVIDENCE_AREAS: dict[str, tuple[str, ...]] = {
    "combo.enforcing_without_dkim": ("DMARC", "DKIM"),
    "combo.hardfail_never_evaluated": ("SPF",),
    "combo.enforcing_without_reporting": ("DMARC",),
    "combo.reporting_never_arrives": ("DMARC",),
    "combo.no_authentication_at_all": ("MX", "SPF", "DKIM"),
}

# Findings filed under an area name that no check queries under. dns.wildcard is
# raised by the DKIM sweep, which is where its evidence lives.
EVIDENCE_AREA_ALIASES: dict[str, tuple[str, ...]] = {"DNS": ("DKIM",)}

# Codes raised by the verification pass itself. Their evidence is the
# verification of one name, named in the finding's evidence dict.
VERIFICATION_CODE_PREFIX = "dns.authoritative_"


@dataclass(frozen=True)
class Observation:
    """One DNS answer this run received, kept as evidence.

    Recursive observations come from the resolver the run was pointed at and
    leave the authoritative fields as None. Observations from the --verify pass
    were asked directly of one of the domain's own nameservers with recursion
    off; for those, `aa` records whether the server answered with authority,
    `rcode` the raw response code, and `soa_serial` the zone serial when the
    response carried one.
    """

    index: int
    area: str
    name: str
    rdtype: str
    server: str
    status: QueryStatus
    values: list[str] = field(default_factory=list)
    ttl: int | None = None
    authenticated: bool = False
    error: str | None = None
    at: str = ""
    from_cache: bool = False
    aa: bool | None = None
    rcode: str | None = None
    soa_serial: int | None = None
    elapsed_ms: float | None = None

    @property
    def key(self) -> str:
        """The question this observation answers, e.g. `_dmarc.example.com TXT`."""
        return f"{self.name} {self.rdtype}"

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "index": self.index,
            "area": self.area,
            "name": self.name,
            "rdtype": self.rdtype,
            "server": self.server,
            "status": str(self.status),
            "values": list(self.values),
            "ttl": self.ttl,
            "authenticated": self.authenticated,
            "error": self.error,
            "at": self.at,
            "from_cache": self.from_cache,
        }
        if self.aa is not None:
            data["aa"] = self.aa
            data["rcode"] = self.rcode
            data["soa_serial"] = self.soa_serial
            data["elapsed_ms"] = self.elapsed_ms
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Observation:
        ttl = data.get("ttl")
        serial = data.get("soa_serial")
        elapsed = data.get("elapsed_ms")
        aa = data.get("aa")
        return cls(
            index=int(data.get("index", 0)),
            area=str(data.get("area", "")),
            name=str(data.get("name", "")),
            rdtype=str(data.get("rdtype", "")),
            server=str(data.get("server", "")),
            status=QueryStatus(data.get("status", "error")),
            values=[str(v) for v in data.get("values") or []],
            ttl=int(ttl) if ttl is not None else None,
            authenticated=bool(data.get("authenticated", False)),
            error=data.get("error"),
            at=str(data.get("at", "")),
            from_cache=bool(data.get("from_cache", False)),
            aa=bool(aa) if aa is not None else None,
            rcode=data.get("rcode"),
            soa_serial=int(serial) if serial is not None else None,
            elapsed_ms=float(elapsed) if elapsed is not None else None,
        )


class VerificationState(StrEnum):
    """What the domain's own nameservers said about a record this run relied on.

    CONFIRMED needs at least two distinct nameservers answering with authority,
    agreeing with each other and with the resolver. CONFLICT means some of those
    answers disagree. UNCONFIRMED is everything else: too few authoritative
    answers to call it either way.
    """

    CONFIRMED = "confirmed"
    CONFLICT = "conflict"
    UNCONFIRMED = "unconfirmed"


# Worst first. A claim resting on several names is only as verified as the least
# verified of them.
UNSETTLED_STATES = frozenset({VerificationState.CONFLICT, VerificationState.UNCONFIRMED})

VERIFICATION_RANK: dict[VerificationState, int] = {
    VerificationState.CONFLICT: 0,
    VerificationState.UNCONFIRMED: 1,
    VerificationState.CONFIRMED: 2,
}


@dataclass(frozen=True)
class NameVerification:
    """The verification of one name that the findings for `area` rest on."""

    area: str
    name: str
    rdtype: str
    state: VerificationState
    reason: str
    zone: str | None = None
    recursive_ref: int | None = None
    authoritative_refs: list[int] = field(default_factory=list)
    # What each nameserver said, in plain words, keyed by nameserver host.
    answers: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.name} {self.rdtype}"

    @property
    def refs(self) -> list[int]:
        """Every observation this verification rests on, resolver first."""
        head = [self.recursive_ref] if self.recursive_ref is not None else []
        return head + [r for r in self.authoritative_refs if r != self.recursive_ref]

    def to_dict(self) -> dict[str, Any]:
        return {
            "area": self.area,
            "name": self.name,
            "rdtype": self.rdtype,
            "state": str(self.state),
            "reason": self.reason,
            "zone": self.zone,
            "recursive_ref": self.recursive_ref,
            "authoritative_refs": list(self.authoritative_refs),
            "answers": dict(self.answers),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NameVerification:
        recursive_ref = data.get("recursive_ref")
        return cls(
            area=str(data.get("area", "")),
            name=str(data.get("name", "")),
            rdtype=str(data.get("rdtype", "")),
            state=VerificationState(data.get("state", "unconfirmed")),
            reason=str(data.get("reason", "")),
            zone=data.get("zone"),
            recursive_ref=int(recursive_ref) if recursive_ref is not None else None,
            authoritative_refs=[int(r) for r in data.get("authoritative_refs") or []],
            answers={str(k): str(v) for k, v in (data.get("answers") or {}).items()},
        )


@dataclass(frozen=True)
class VerificationResult:
    """The outcome of the --verify pass for one domain."""

    names: list[NameVerification] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def for_area(self, area: str) -> NameVerification | None:
        for item in self.names:
            if item.area == area:
                return item
        return None

    def for_key(self, name: str, rdtype: str) -> NameVerification | None:
        for item in self.names:
            if item.name == name and item.rdtype == rdtype:
                return item
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"names": [n.to_dict() for n in self.names]}

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], findings: list[Finding] | None = None
    ) -> VerificationResult:
        return cls(
            names=[NameVerification.from_dict(n) for n in data.get("names") or []],
            findings=list(findings or []),
        )


def finding_areas(finding: Finding) -> tuple[str, ...]:
    """The observation areas a finding's evidence is drawn from."""
    if finding.area == "COMBINED":
        return COMBINED_EVIDENCE_AREAS.get(finding.code, EVIDENCE_AREAS)
    return EVIDENCE_AREA_ALIASES.get(finding.area, (finding.area,))


def finding_verifications(
    finding: Finding, verification: VerificationResult | None
) -> list[NameVerification]:
    """The verified names a finding rests on. Empty when none were verified."""
    if verification is None:
        return []
    if finding.code.startswith(VERIFICATION_CODE_PREFIX):
        item = verification.for_key(
            finding.evidence.get("name", ""), finding.evidence.get("rdtype", "")
        )
        return [item] if item is not None else []
    areas = finding_areas(finding)
    return [item for item in verification.names if item.area in areas]


def evidence_refs(
    finding: Finding,
    observations: list[Observation],
    verification: VerificationResult | None = None,
) -> list[int]:
    """Indices into `observations` of every answer `finding` rests on.

    The one function that ties a finding to its evidence. An observation's area
    is the check that asked, so a DMARC finding cites the _dmarc lookup and any
    reporting authorization lookups, an SPF finding the apex TXT record and
    every include it walked, and so on. Verified names add the nameservers' own
    answers on top.
    """
    refs: set[int] = set()
    if not finding.code.startswith(VERIFICATION_CODE_PREFIX):
        areas = finding_areas(finding)
        refs.update(o.index for o in observations if o.area in areas)
    for item in finding_verifications(finding, verification):
        refs.update(item.refs)
    return sorted(refs)


def combined_state(items: list[NameVerification]) -> VerificationState | None:
    """The least verified state among `items`, or None when there are none."""
    if not items:
        return None
    return min((i.state for i in items), key=lambda s: VERIFICATION_RANK[s])


# ---------------------------------------------------------------------------
# domain result
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScoredFinding:
    """A finding paired with the weight the active config gave it.

    This is what makes a score explainable: every point in a total traces back
    to one of these, with the rationale the config author wrote.
    """

    finding: Finding
    weight: int
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = self.finding.to_dict()
        data["weight"] = self.weight
        data["rationale"] = self.rationale
        return data


@dataclass(frozen=True)
class DomainResult:
    """Everything known about one domain from one run."""

    domain: str
    resolver: str
    checked_at: str
    posture: Posture = Posture.SENDING
    mx: MxResult = field(default_factory=MxResult)
    spf: SpfResult = field(default_factory=SpfResult)
    dmarc: DmarcResult = field(default_factory=DmarcResult)
    dkim: DkimResult = field(default_factory=DkimResult)
    extras: ExtrasResult = field(default_factory=ExtrasResult)
    combo: list[Finding] = field(default_factory=list)
    scored: list[ScoredFinding] = field(default_factory=list)
    # None for a non-sending domain. A number here reads as comparable with
    # every other domain in the list, and a parked domain is not on that
    # scale at all. raw_score stays populated and orders within the track.
    score: int | None = 0
    # The uncapped total. Three of 26 real domains exceeded 100, so the shown
    # score cannot rank the worst-configured prospects against each other - the
    # single question this tool exists to answer. The clamped score stays the
    # client-facing number and remains comparable to history; this ranks.
    raw_score: int = 0
    risk: str = "low"
    confidence: float = 1.0
    confidence_label: Confidence = Confidence.HIGH
    low_confidence_share: float = 0.0
    error: str | None = None
    passthrough: dict[str, str] = field(default_factory=dict)
    # Every DNS answer this run received, in arrival order. Findings cite these
    # by index; see evidence_refs.
    observations: list[Observation] = field(default_factory=list)
    # Present only when the run was asked to verify against the domain's own
    # nameservers (--verify). None is "not checked", never "checked and fine".
    verification: VerificationResult | None = None

    @property
    def stated_findings(self) -> list[ScoredFinding]:
        """The scored findings this run may state as facts on a page or a CSV row.

        Everything in `scored` except findings that rest on a DKIM absence the
        sweep could not establish (see DkimResult.can_state_absence). Those stay
        in the score, at the confidence the check gave them; they are only kept
        out of sentences that would tell a client their mail is unsigned.

        With --verify, findings resting on a name the domain's own nameservers
        did not confirm (conflict or unconfirmed) are kept out the same way: the
        answer they were built from is not established, and a sentence built on
        it could tell a client a record is missing when it is not.
        """
        stated = [s for s in self.scored if not self.is_unsettled(s.finding)]
        if self.dkim.can_state_absence:
            return stated
        return [s for s in stated if s.finding.code not in DKIM_ABSENCE_CODES]

    def is_unsettled(self, finding: Finding) -> bool:
        """True when --verify ran and did not confirm what `finding` rests on.

        The verification pass's own findings describe the disagreement itself,
        so they are never unsettled.
        """
        if finding.code.startswith(VERIFICATION_CODE_PREFIX):
            return False
        state = self.verification_for(finding)
        return state is not None and state in UNSETTLED_STATES

    @property
    def unsettled_areas(self) -> list[str]:
        """Areas --verify could not confirm, excluding ones already unobserved.

        An unobserved area already says the lookup failed; saying it twice adds
        nothing. Empty when the run did not verify.
        """
        if self.verification is None:
            return []
        unobserved = set(self.unobserved_areas)
        return [
            item.area
            for item in self.verification.names
            if item.state in UNSETTLED_STATES and item.area not in unobserved
        ]

    @property
    def findings(self) -> list[Finding]:
        """Every finding from every check, worst severity first."""
        collected = [
            *self.mx.findings,
            *self.spf.findings,
            *self.dmarc.findings,
            *self.dkim.findings,
            *self.extras.findings,
            *self.combo,
            *(self.verification.findings if self.verification else []),
        ]
        return sorted(collected, key=lambda f: SEVERITY_RANK[f.severity])

    def evidence_for(self, finding: Finding) -> list[int]:
        """Indices into `observations` of the answers `finding` rests on."""
        return evidence_refs(finding, self.observations, self.verification)

    def verification_for(self, finding: Finding) -> VerificationState | None:
        """The least verified state among the names `finding` rests on.

        None when the run did not verify, or when nothing this finding rests on
        was among the names verified (DKIM selectors, BIMI, DNSSEC).
        """
        return combined_state(finding_verifications(finding, self.verification))

    def _annotate(self, data: dict[str, Any], finding: Finding) -> dict[str, Any]:
        """Add the evidence trail to one serialised finding.

        Additive only: the finding's own keys, its evidence dict included, are
        left exactly as Finding.to_dict wrote them.
        """
        data["evidence_refs"] = self.evidence_for(finding)
        if self.verification is not None:
            items = finding_verifications(finding, self.verification)
            state = combined_state(items)
            data["verification"] = {
                "state": str(state) if state is not None else "not_checked",
                "names": [item.key for item in items],
            }
        return data

    @property
    def unobserved_areas(self) -> list[str]:
        """Areas this run failed to get an answer about.

        An "unreachable" finding carries weight 0 on purpose, because a failure
        of our own vantage point is not a gap in the domain. But confidence is a
        weight-weighted mean over findings that scored above zero, so a weight-0
        finding is invisible to it, and a domain whose DMARC could not be read
        was reporting confidence as though it had been read cleanly. This is the
        list the scorer uses to cap that figure.
        """
        codes = {f.code for f in self.findings}
        areas: list[str] = []
        if not self.dkim.observed:
            areas.append("DKIM")
        if "dmarc.unreachable" in codes:
            areas.append("DMARC")
        if "mx.unreachable" in codes:
            areas.append("MX")
        for label, probe in (
            ("TLS-RPT", self.extras.tlsrpt),
            ("MTA-STS", self.extras.mtasts.dns),
            ("BIMI", self.extras.bimi),
        ):
            if probe.status.is_our_fault:
                areas.append(label)
        return areas

    @property
    def worst_severity(self) -> Severity:
        if self.error:
            return Severity.CRITICAL
        return min(
            (f.severity for f in self.findings),
            key=lambda s: SEVERITY_RANK[s],
            default=Severity.INFO,
        )

    @property
    def headline(self) -> str:
        """The single highest-weighted finding, for a one-line summary."""
        if self.error:
            return self.error
        # stated_findings, not scored: a headline is a sentence, and a partial
        # DKIM sweep may score an absence it cannot state.
        ranked = sorted(self.stated_findings, key=lambda s: s.weight, reverse=True)
        for item in ranked:
            if item.weight > 0:
                return item.finding.title
        return "no authentication gaps observed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "resolver": self.resolver,
            "checked_at": self.checked_at,
            "posture": str(self.posture),
            "error": self.error,
            "score": self.score,
            "raw_score": self.raw_score,
            "risk": self.risk,
            "confidence": round(self.confidence, 3),
            "confidence_label": str(self.confidence_label),
            "low_confidence_share": round(self.low_confidence_share, 3),
            "unobserved_areas": self.unobserved_areas,
            "worst_severity": str(self.worst_severity),
            "headline": self.headline,
            "mx": self.mx.to_dict(),
            "spf": self.spf.to_dict(),
            "dmarc": self.dmarc.to_dict(),
            "dkim": self.dkim.to_dict(),
            "extras": self.extras.to_dict(),
            "findings": [self._annotate(f.to_dict(), f) for f in self.findings],
            "scored_findings": [
                self._annotate(s.to_dict(), s.finding) for s in self.scored
            ],
            "passthrough": dict(self.passthrough),
            "observations": [o.to_dict() for o in self.observations],
            **(
                {
                    "verification": self.verification.to_dict(),
                    "unsettled_areas": self.unsettled_areas,
                }
                if self.verification is not None
                else {}
            ),
        }

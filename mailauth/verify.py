"""
mailauth/verify.py - the --verify pass: checks the records a run relied on
against the nameservers that publish them.

Why this and not a second resolver. A recursive resolver's answer can be stale
(a "no such record" answer is cached for up to the zone's negative TTL, so a
record published an hour ago can still read as missing), filtered, or wrong. A
second recursive resolver does not settle any of that: two resolvers can hold
the same stale answer, and agreement between them proves only that they agree.
The domain's own nameservers are the source every resolver copies from, so the
records each finding rests on are asked for again, directly, with recursion off.

What counts as what, per name:
  - confirmed: at least two distinct nameservers answered with authority (the
    AA flag), they agree with each other, and they agree with the resolver
  - conflict: nameservers that answered with authority disagree with each
    other, or agree with each other and not with the resolver
  - unconfirmed: everything else - one authoritative answer, answers without
    authority (a lame delegation), timeouts, REFUSED, SERVFAIL, nameservers that
    could not be found, or a resolver lookup that failed in the first place

Only the record each finding is about counts: an apex TXT answer is compared on
its v=spf1 strings, so a verification token published on one nameserver a
minute before the other does not read as an SPF conflict. MX answers are
compared as a whole.

An alias (CNAME) at a verified name is followed into the target's zone, up to
three steps, and the target's own nameservers are asked in the same way. Each
step needs two agreeing authoritative answers before the chain can confirm. A
longer chain is reported as unconfirmed rather than followed.

Limits, which bound what "confirmed" can mean:
  - Authoritative answers show what the zone serves now. Receivers may still
    hold an older answer until its TTL runs out, so a record changed minutes ago
    can be confirmed here and still be seen the old way elsewhere.
  - Two nameserver names can be one anycast service, so two agreeing answers do
    not always mean two independent machines. And a zone served differently to
    different networks (split horizon) answers only for the network asking.
  - Whether the resolver validated DNSSEC is recorded on each resolver
    observation (`authenticated`). The direct questions here are not validated.
  - None of this shows how mail is actually signed or delivered. Only the
    domain's DMARC aggregate reports show that.
  - DKIM selectors, BIMI, DNSSEC and the hosts an SPF record includes are not
    verified. A DKIM miss cannot be confirmed by anyone outside the domain, and
    the includes belong to other domains.

This module makes no network call of its own. Everything goes through an
AuthoritativeTransport, so the whole pass runs offline against fakes in tests.
"""

from __future__ import annotations

from dataclasses import dataclass

from .dns_client import (
    AuthAnswer,
    AuthoritativeTransport,
    NameserverSet,
    RecordingResolver,
    normalise,
    prefixed,
)
from .models import (
    VERIFY_AREA,
    Confidence,
    Finding,
    NameVerification,
    Observation,
    QueryStatus,
    Severity,
    VerificationResult,
    VerificationState,
)

CONFLICT_CODE = "dns.authoritative_conflict"


@dataclass(frozen=True)
class VerifiedRecord:
    """One name the --verify pass checks, and how its answers are compared."""

    area: str
    prefix: str  # "" for the domain itself
    rdtype: str
    # Only values starting with this (case-insensitive) are compared. None
    # compares every value, lower-cased.
    marker: str | None


# The names behind every weighted finding and every record the report suggests.
VERIFIED_RECORDS: tuple[VerifiedRecord, ...] = (
    VerifiedRecord("SPF", "", "TXT", "v=spf1"),
    VerifiedRecord("DMARC", "_dmarc", "TXT", "v=dmarc1"),
    VerifiedRecord("MX", "", "MX", None),
    VerifiedRecord("TLS-RPT", "_smtp._tls", "TXT", "v=tlsrptv1"),
    VerifiedRecord("MTA-STS", "_mta-sts", "TXT", "v=stsv1"),
)

AREA_NOUNS = {
    "SPF": "SPF record",
    "DMARC": "DMARC record",
    "MX": "MX records",
    "TLS-RPT": "TLS-RPT record",
    "MTA-STS": "MTA-STS record",
}

# Outcomes that answer the question. Everything else says nothing about the zone.
ANSWERED = frozenset({"answer", "cname", "nodata", "nxdomain"})
# Outcomes worth trying the nameserver's next address for.
RETRYABLE = frozenset({"timeout", "error"})

# A compared answer: ("present", value, ...), ("absent",) or ("cname", target).
State = tuple[str, ...]


def relevant(values: list[str], marker: str | None) -> tuple[str, ...]:
    """The values the comparison is about, in a stable order."""
    if marker is None:
        return tuple(sorted(v.strip().lower() for v in values))
    return tuple(sorted(v.strip() for v in values if v.strip().lower().startswith(marker)))


def answer_state(answer: AuthAnswer, marker: str | None) -> State:
    """Reduce one authoritative answer to what the comparison looks at."""
    if answer.outcome == "cname" and answer.cname:
        return ("cname", answer.cname)
    if answer.outcome == "answer":
        kept = relevant(answer.values, marker)
        return ("present", *kept) if kept else ("absent",)
    return ("absent",)


def resolver_state(observation: Observation | None, marker: str | None) -> State | None:
    """Reduce the resolver's answer the same way. None when it gave no answer."""
    if observation is None or observation.status.is_our_fault:
        return None
    if observation.status == QueryStatus.OK:
        kept = relevant(observation.values, marker)
        return ("present", *kept) if kept else ("absent",)
    return ("absent",)


def describe(state: State, noun: str) -> str:
    """A compared state in plain words, for a reason or an evidence entry."""
    if state[0] == "present":
        return " | ".join(state[1:])
    if state[0] == "cname":
        return f"an alias to {state[1]}"
    return f"no {noun}"


def summarise(answer: AuthAnswer, marker: str | None, noun: str) -> str:
    """What one nameserver said, in plain words."""
    if answer.outcome in ANSWERED:
        said = describe(answer_state(answer, marker), noun)
        return said if answer.aa else f"{said} (answered without authority)"
    return {
        "referral": "referred the question elsewhere instead of answering",
        "refused": "refused the question",
        "servfail": "returned a server failure",
        "timeout": "did not answer in time",
    }.get(answer.outcome, f"could not be asked ({answer.error or 'error'})")


def first_resolver_observation(
    observations: list[Observation], name: str, rdtype: str
) -> Observation | None:
    """The resolver's answer for this question, as the checks received it."""
    for item in observations:
        if (
            item.area != VERIFY_AREA
            and item.aa is None
            and item.name == name
            and item.rdtype == rdtype
        ):
            return item
    return None


def conflict_finding(item: NameVerification) -> Finding:
    """The finding a conflict raises, naming what each nameserver said."""
    noun = AREA_NOUNS.get(item.area, "record")
    return Finding(
        code=CONFLICT_CODE,
        area="DNS",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title=f"The answers for this domain's {noun} do not agree",
        detail=(
            f"{item.reason[:1].upper()}{item.reason[1:]}. Until they agree, what a "
            f"receiving server sees depends on which nameserver its resolver happened "
            f"to ask, so nothing about this record is treated as settled."
        ),
        evidence={"name": item.name, "rdtype": item.rdtype, **item.answers},
    )


class Verifier:
    """Runs the --verify pass for one domain at a time.

    Holds no state between domains, so one instance serves every thread of a
    batch. The transport is the only thing that touches the network.
    """

    def __init__(
        self,
        transport: AuthoritativeTransport,
        max_servers: int = 4,
        max_aliases: int = 3,
    ) -> None:
        self._transport = transport
        self._max_servers = max(1, max_servers)
        self._max_aliases = max(0, max_aliases)

    def verify(self, domain: str, recorder: RecordingResolver) -> VerificationResult:
        """Verify every name in VERIFIED_RECORDS, filing each answer as evidence."""
        domain = normalise(domain)
        zones: dict[str, str | None] = {}
        nameservers: dict[str, tuple[NameserverSet, int]] = {}
        names: list[NameVerification] = []
        findings: list[Finding] = []
        for record in VERIFIED_RECORDS:
            name = prefixed(record.prefix, domain) if record.prefix else domain
            item = self._verify_one(record, name, recorder, zones, nameservers)
            names.append(item)
            if item.state == VerificationState.CONFLICT:
                findings.append(conflict_finding(item))
        return VerificationResult(names=names, findings=findings)

    def _verify_one(
        self,
        record: VerifiedRecord,
        name: str,
        recorder: RecordingResolver,
        zones: dict[str, str | None],
        nameservers: dict[str, tuple[NameserverSet, int]],
    ) -> NameVerification:
        noun = AREA_NOUNS.get(record.area, "record")
        observed = first_resolver_observation(recorder.observations, name, record.rdtype)
        refs: list[int] = []
        answers: dict[str, str] = {}
        first_zone: str | None = None

        def done(state: VerificationState, reason: str) -> NameVerification:
            return NameVerification(
                area=record.area,
                name=name,
                rdtype=record.rdtype,
                state=state,
                reason=reason,
                zone=first_zone,
                recursive_ref=observed.index if observed is not None else None,
                authoritative_refs=list(refs),
                answers=dict(answers),
            )

        target = name
        fewest: int | None = None
        for hop in range(self._max_aliases + 1):
            if target not in zones:
                zones[target] = self._transport.zone_of(target)
            zone = zones[target]
            if hop == 0:
                first_zone = zone
            if zone is None:
                return done(
                    VerificationState.UNCONFIRMED,
                    f"the zone holding {target} could not be found",
                )
            if zone not in nameservers:
                found = self._transport.nameservers(zone)
                nameservers[zone] = (
                    found,
                    recorder.record_nameservers(found, self._transport.recursive_server),
                )
            found, ns_ref = nameservers[zone]
            if ns_ref not in refs:
                refs.append(ns_ref)
            servers = found.servers[: self._max_servers]
            if not servers:
                return done(
                    VerificationState.UNCONFIRMED,
                    f"no nameservers could be found for {zone}",
                )

            asked = self._ask_each(servers, target, record.rdtype, recorder, refs)
            for host, answer in asked.items():
                label = host if hop == 0 else f"{host} (for {target})"
                answers[label] = summarise(answer, record.marker, noun)

            usable = {h: a for h, a in asked.items() if a.aa and a.outcome in ANSWERED}
            states = {h: answer_state(a, record.marker) for h, a in usable.items()}
            if len(set(states.values())) > 1:
                parts = [f"{h} has {describe(s, noun)}" for h, s in sorted(states.items())]
                return done(VerificationState.CONFLICT, ", while ".join(parts))
            if not usable:
                detail = "; ".join(
                    f"{h} {answers_for(a, record, noun)}" for h, a in asked.items()
                )
                return done(
                    VerificationState.UNCONFIRMED,
                    f"no nameserver answered with authority ({detail})",
                )

            fewest = len(usable) if fewest is None else min(fewest, len(usable))
            state = next(iter(states.values()))
            if state[0] == "cname":
                if hop == self._max_aliases:
                    return done(
                        VerificationState.UNCONFIRMED,
                        f"the name is an alias chain longer than {self._max_aliases} steps",
                    )
                target = state[1]
                continue

            seen = resolver_state(observed, record.marker)
            if seen is None:
                reason = (
                    "this run has no resolver answer for the name"
                    if observed is None
                    else "the resolver's own lookup of this name failed, so there was "
                    "nothing to confirm"
                )
                return done(VerificationState.UNCONFIRMED, reason)
            if seen != state:
                return done(
                    VerificationState.CONFLICT,
                    f"the nameservers have {describe(state, noun)}, while the resolver "
                    f"returned {describe(seen, noun)}",
                )
            if fewest < 2:
                return done(
                    VerificationState.UNCONFIRMED,
                    "only one nameserver answered with authority, and confirming needs two",
                )
            return done(
                VerificationState.CONFIRMED,
                f"{fewest} nameservers answered with authority and agree with the resolver",
            )

        # Unreachable: every pass through the loop returns or follows an alias,
        # and the last permitted pass cannot follow one.
        return done(VerificationState.UNCONFIRMED, "the alias chain could not be followed")

    def _ask_each(
        self,
        servers: list[tuple[str, list[str]]],
        name: str,
        rdtype: str,
        recorder: RecordingResolver,
        refs: list[int],
    ) -> dict[str, AuthAnswer]:
        """Ask every nameserver once, trying its next address only on a failure."""
        asked: dict[str, AuthAnswer] = {}
        for host, addresses in servers:
            # IPv4 first: many networks have no IPv6 route, and a nameserver that
            # answers on its IPv4 address has answered.
            ordered = sorted(addresses, key=lambda a: (":" in a, a))
            answer: AuthAnswer | None = None
            for address in ordered:
                answer = self._transport.ask(host, address, name, rdtype)
                refs.append(recorder.record_authoritative(answer))
                if answer.outcome not in RETRYABLE:
                    break
            if answer is None:
                answer = AuthAnswer(
                    server=host,
                    address="",
                    name=name,
                    rdtype=rdtype,
                    outcome="error",
                    error="no address was found for this nameserver",
                )
                refs.append(recorder.record_authoritative(answer))
            asked[host] = answer
        return asked


def answers_for(answer: AuthAnswer, record: VerifiedRecord, noun: str) -> str:
    """One nameserver's answer, phrased to follow its host name in a sentence."""
    said = summarise(answer, record.marker, noun)
    if answer.outcome in ANSWERED:
        return f"returned {said}"
    return said

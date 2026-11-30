"""
tests/test_verify.py - the --verify pass and the evidence trail.

Every case builds a domain, a resolver answer and a set of authoritative
answers, runs the real engine with a fake transport, and measures what comes
out: the verification state per name, the findings stated on the page and the
CSV row, the one-pager lines and the JSON. No case reads code to reason about
it, and none touches the network: a fixture refuses to open a socket.

The rules under test:
  - confirmed needs two or more nameservers answering with authority, agreeing
    with each other and with the resolver
  - any disagreement among those nameservers, or between them and the
    resolver, is a conflict
  - fewer than two usable authoritative answers (one server, timeouts,
    SERVFAIL, answers without authority) is unconfirmed
  - neither conflict nor unconfirmed is ever rendered as a missing record
  - every finding cites the DNS answers it rests on
"""

from __future__ import annotations

import socket
from collections.abc import Callable

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest
from conftest import RSA_2048_P, FakeResolver

from mailauth.cli import _result_from_payload, render_terminal, result_to_row
from mailauth.dns_client import AuthAnswer, NameserverSet, interpret_authoritative_response
from mailauth.engine import check_domain
from mailauth.models import DomainResult, VerificationState
from mailauth.report import render_markdown
from mailauth.scoring import Weights, score
from mailauth.verify import CONFLICT_CODE, Verifier

DOMAIN = "verified.test"

# A domain that publishes everything the verify pass checks.
ZONE: dict[tuple[str, str], list[str]] = {
    (DOMAIN, "MX"): ["0 verified-test.mail.protection.outlook.com"],
    ("verified-test.mail.protection.outlook.com", "A"): ["104.47.1.1"],
    (DOMAIN, "TXT"): ["v=spf1 include:spf.protection.outlook.com -all", "token=abc"],
    ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 -all"],
    (f"_dmarc.{DOMAIN}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:d@{DOMAIN}"],
    (f"selector1._domainkey.{DOMAIN}", "TXT"): [f"v=DKIM1; k=rsa; p={RSA_2048_P}"],
    (f"_smtp._tls.{DOMAIN}", "TXT"): [f"v=TLSRPTv1; rua=mailto:t@{DOMAIN}"],
    (f"_mta-sts.{DOMAIN}", "TXT"): ["v=STSv1; id=1"],
    (DOMAIN, "SOA"): [f"ns1.{DOMAIN}. h.{DOMAIN}. 1 2 3 4 5"],
}

DMARC = (f"_dmarc.{DOMAIN}", "TXT")
MTA_STS = (f"_mta-sts.{DOMAIN}", "TXT")
TLS_RPT = (f"_smtp._tls.{DOMAIN}", "TXT")
APEX_MX = (DOMAIN, "MX")

# One nameserver's behaviour for one question: a list of values (an
# authoritative answer), None (authoritative NXDOMAIN), or one of the outcome
# names "servfail", "timeout", "refused", or "noaa" (the zone's answer, sent
# without the AA flag, as a lame delegation does).
Spec = list[str] | str | None


class FakeAuthority:
    """The --verify transport, answering from per-server zones. No sockets."""

    recursive_server = "fake-recursive"

    def __init__(
        self,
        zone: dict[tuple[str, str], list[str]],
        hosts: tuple[str, ...] = ("ns1.verified.test", "ns2.verified.test"),
        overrides: dict[str, dict[tuple[str, str], Spec]] | None = None,
        addresses: dict[str, list[str]] | None = None,
    ) -> None:
        self.zone = dict(zone)
        self.hosts = hosts
        self.overrides = overrides or {}
        self.addresses = addresses or {}
        self.asked: list[tuple[str, str, str, str]] = []

    def zone_of(self, name: str) -> str | None:
        return DOMAIN

    def nameservers(self, zone: str) -> NameserverSet:
        servers = [
            (host, self.addresses.get(host, [f"192.0.2.{i + 1}"]))
            for i, host in enumerate(self.hosts)
        ]
        return NameserverSet(queried=zone, zone=zone, servers=servers)

    def ask(self, server: str, address: str, name: str, rdtype: str) -> AuthAnswer:
        self.asked.append((server, address, name, rdtype))
        key = (name, rdtype)
        per_server = self.overrides.get(server, {})
        spec: Spec = per_server[key] if key in per_server else self.zone.get(key)
        aa = True
        if spec == "noaa":
            spec, aa = self.zone.get(key), False
        if isinstance(spec, str):
            return AuthAnswer(server, address, name, rdtype, spec, rcode=spec.upper())
        if spec:
            return AuthAnswer(
                server,
                address,
                name,
                rdtype,
                "answer",
                aa=aa,
                values=list(spec),
                rcode="NOERROR",
            )
        return AuthAnswer(
            server, address, name, rdtype, "nxdomain", aa=aa, rcode="NXDOMAIN"
        )


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any socket opened by a test in this file is a failure."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("test_verify opened a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def run(
    weights: Weights,
    resolver_zone: dict[tuple[str, str], list[str]] | None = None,
    authority: FakeAuthority | None = None,
    fail: set[tuple[str, str]] | None = None,
) -> DomainResult:
    resolver = FakeResolver(ZONE if resolver_zone is None else resolver_zone, fail=fail)
    verifier = Verifier(authority) if authority is not None else None
    return score(check_domain(resolver, DOMAIN, verifier=verifier), weights)


def without(*keys: tuple[str, str]) -> dict[tuple[str, str], list[str]]:
    return {k: v for k, v in ZONE.items() if k not in keys}


def state(result: DomainResult, area: str) -> VerificationState:
    assert result.verification is not None
    item = result.verification.for_area(area)
    assert item is not None
    return item.state


def page_lines(result: DomainResult) -> set[str]:
    return {line.strip() for line in render_markdown(result).splitlines() if line.strip()}


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


def test_authoritative_agreement_confirms(weights: Weights) -> None:
    authority = FakeAuthority(ZONE)
    result = run(weights, authority=authority)

    for area in ("SPF", "DMARC", "MX", "TLS-RPT", "MTA-STS"):
        assert state(result, area) == VerificationState.CONFIRMED, area
    assert result.unsettled_areas == []
    assert not any(f.code == CONFLICT_CODE for f in result.findings)
    # Both nameservers were asked every verified question, directly.
    hosts = {server for server, _, _, _ in authority.asked}
    assert hosts == {"ns1.verified.test", "ns2.verified.test"}


def test_apex_txt_compares_only_the_spf_string(weights: Weights) -> None:
    # A verification token on one nameserver and not the other is not an SPF
    # disagreement: only v=spf1 strings are compared.
    authority = FakeAuthority(
        ZONE,
        overrides={"ns2.verified.test": {(DOMAIN, "TXT"): [ZONE[(DOMAIN, "TXT")][0]]}},
    )
    result = run(weights, authority=authority)
    assert state(result, "SPF") == VerificationState.CONFIRMED


def test_authoritative_servers_disagree_is_conflict(weights: Weights) -> None:
    # The resolver says no DMARC record. One nameserver has one, the other not.
    authority = FakeAuthority(
        without(DMARC),
        overrides={"ns1.verified.test": {DMARC: ZONE[DMARC]}},
    )
    result = run(weights, resolver_zone=without(DMARC), authority=authority)

    assert state(result, "DMARC") == VerificationState.CONFLICT
    item = result.verification.for_area("DMARC")
    assert "ns1.verified.test has v=DMARC1" in item.reason
    assert "ns2.verified.test has no DMARC record" in item.reason
    conflicts = [f for f in result.findings if f.code == CONFLICT_CODE]
    assert len(conflicts) == 1
    assert conflicts[0].evidence["name"] == DMARC[0]
    assert_not_rendered_missing(weights, result, "DMARC")


def test_authoritative_agree_but_resolver_differs_is_conflict(weights: Weights) -> None:
    # Both nameservers publish p=reject; the resolver still returns NXDOMAIN
    # (a cached negative answer from before the record was added).
    result = run(weights, resolver_zone=without(DMARC), authority=FakeAuthority(ZONE))

    assert state(result, "DMARC") == VerificationState.CONFLICT
    reason = result.verification.for_area("DMARC").reason
    assert "the nameservers have v=DMARC1" in reason
    assert "the resolver returned no DMARC record" in reason
    assert_not_rendered_missing(weights, result, "DMARC")


def test_single_authoritative_server_is_unconfirmed(weights: Weights) -> None:
    result = run(weights, authority=FakeAuthority(ZONE, hosts=("ns1.verified.test",)))
    for area in ("SPF", "DMARC", "MX", "TLS-RPT", "MTA-STS"):
        assert state(result, area) == VerificationState.UNCONFIRMED, area
        assert "only one nameserver" in result.verification.for_area(area).reason


def test_answers_without_authority_do_not_confirm(weights: Weights) -> None:
    # Two servers agreeing with the resolver, neither with the AA flag: the
    # same as two recursive resolvers agreeing, which proves nothing.
    noaa = {DMARC: "noaa"}
    authority = FakeAuthority(
        ZONE, overrides={"ns1.verified.test": noaa, "ns2.verified.test": noaa}
    )
    result = run(weights, authority=authority)
    assert state(result, "DMARC") == VerificationState.UNCONFIRMED
    assert (
        "no nameserver answered with authority"
        in result.verification.for_area("DMARC").reason
    )


def test_resolver_alone_is_never_confirmation(weights: Weights) -> None:
    result = run(weights)
    assert result.verification is None
    data = result.to_dict()
    assert "verification" not in data
    assert all("verification" not in f for f in data["findings"])


def test_authoritative_timeout_is_unconfirmed(weights: Weights) -> None:
    # ns2 times out on both its addresses. One authoritative answer is left.
    authority = FakeAuthority(
        ZONE,
        overrides={"ns2.verified.test": {DMARC: "timeout"}},
        addresses={"ns2.verified.test": ["192.0.2.2", "2001:db8::2"]},
    )
    result = run(weights, authority=authority)

    assert state(result, "DMARC") == VerificationState.UNCONFIRMED
    # The next address was tried after the timeout, IPv4 first.
    asked = [
        a for s, a, n, _ in authority.asked if s == "ns2.verified.test" and n == DMARC[0]
    ]
    assert asked == ["192.0.2.2", "2001:db8::2"]
    item = result.verification.for_area("DMARC")
    assert item.answers["ns2.verified.test"] == "did not answer in time"


def test_all_authoritative_timeouts_with_resolver_absent_is_not_missing(
    weights: Weights,
) -> None:
    timeout = {DMARC: "timeout"}
    authority = FakeAuthority(
        without(DMARC),
        overrides={"ns1.verified.test": timeout, "ns2.verified.test": timeout},
    )
    result = run(weights, resolver_zone=without(DMARC), authority=authority)
    assert state(result, "DMARC") == VerificationState.UNCONFIRMED
    assert_not_rendered_missing(weights, result, "DMARC")


def test_authoritative_servfail_is_unconfirmed(weights: Weights) -> None:
    servfail = {MTA_STS: "servfail"}
    authority = FakeAuthority(
        ZONE, overrides={"ns1.verified.test": servfail, "ns2.verified.test": servfail}
    )
    result = run(weights, authority=authority)
    assert state(result, "MTA-STS") == VerificationState.UNCONFIRMED
    assert "returned a server failure" in result.verification.for_area("MTA-STS").reason


def test_servfail_from_one_of_three_still_confirms(weights: Weights) -> None:
    authority = FakeAuthority(
        ZONE,
        hosts=("ns1.verified.test", "ns2.verified.test", "ns3.verified.test"),
        overrides={"ns3.verified.test": {MTA_STS: "servfail"}},
    )
    result = run(weights, authority=authority)
    assert state(result, "MTA-STS") == VerificationState.CONFIRMED


# The case the earlier work left failing: the resolver says there is no MTA-STS
# record, and the nameservers that would settle it SERVFAIL or time out. The
# resolver's answer stands as data, but nothing may state it as an absence.
@pytest.mark.parametrize("outcome", ["servfail", "timeout", "refused"])
@pytest.mark.parametrize(
    ("area", "key"),
    [("MTA-STS", MTA_STS), ("TLS-RPT", TLS_RPT), ("DMARC", DMARC), ("MX", APEX_MX)],
)
def test_unsettled_absence_is_never_rendered_missing(
    weights: Weights, area: str, key: tuple[str, str], outcome: str
) -> None:
    failing = {key: outcome}
    unsettled = run(
        weights,
        resolver_zone=without(key),
        authority=FakeAuthority(
            without(key),
            overrides={"ns1.verified.test": failing, "ns2.verified.test": failing},
        ),
    )
    assert state(unsettled, area) == VerificationState.UNCONFIRMED
    assert_not_rendered_missing(weights, unsettled, area, key)


def test_recursive_failure_with_verify_stays_unobserved(weights: Weights) -> None:
    # The resolver's own MTA-STS lookup failed. The nameservers answering does
    # not turn that into an observation the run never made.
    result = run(weights, authority=FakeAuthority(ZONE), fail={MTA_STS})
    assert state(result, "MTA-STS") == VerificationState.UNCONFIRMED
    assert "MTA-STS" in result.unobserved_areas
    assert "MTA-STS" not in result.unsettled_areas
    assert result_to_row(result)["mtasts"] == "unknown"


# ---------------------------------------------------------------------------
# never rendered as missing
# ---------------------------------------------------------------------------


def assert_not_rendered_missing(
    weights: Weights, result: DomainResult, area: str, key: tuple[str, str] | None = None
) -> None:
    """Measure `result` against a confirmed absence of the same record.

    Builds the control (resolver and both nameservers agree the record is
    absent) and the healthy baseline, then checks that nothing the control says
    about the absence, and the baseline does not, appears in `result`: not a
    stated finding, not a CSV cell, not a one-pager line, not a terminal line.
    """
    key = (
        key or {"DMARC": DMARC, "MTA-STS": MTA_STS, "TLS-RPT": TLS_RPT, "MX": APEX_MX}[area]
    )
    base = run(weights, authority=FakeAuthority(ZONE))
    control = run(
        weights, resolver_zone=without(key), authority=FakeAuthority(without(key))
    )
    assert state(control, area) == VerificationState.CONFIRMED

    def stated(r: DomainResult) -> set[str]:
        return {s.finding.code for s in r.stated_findings if s.weight > 0}

    leaked_codes = (stated(result) - stated(base)) & (stated(control) - stated(base))
    assert not leaked_codes

    row, base_row, control_row = (
        result_to_row(result),
        result_to_row(base),
        result_to_row(control),
    )
    # The score keeps every finding by design (held back from sentences, not
    # from the total), so the number columns are not claims of absence. The
    # headline and all_findings are built from the stated findings, which are
    # compared by code above.
    derived = {"score", "raw_score", "risk", "confidence", "confidence_label"}
    derived |= {"headline", "all_findings"}
    leaked_cells = [
        c for c in row if c not in derived and row[c] == control_row[c] != base_row[c]
    ]
    assert not leaked_cells, leaked_cells

    def lines(r: DomainResult) -> set[str]:
        return {
            line for line in page_lines(r) if not line.startswith(("Score ", "**Reviewed"))
        }

    leaked_lines = (lines(result) - lines(base)) & (lines(control) - lines(base))
    assert not leaked_lines, sorted(leaked_lines)[:3]

    terminal = render_terminal(result)
    for finding in control.findings:
        if finding.code not in {f.code for f in base.findings}:
            assert finding.title not in terminal


def test_conflict_holds_back_advice_and_says_why(weights: Weights) -> None:
    result = run(weights, resolver_zone=without(DMARC), authority=FakeAuthority(ZONE))
    page = render_markdown(result)
    assert "There is no DMARC record" not in page
    assert "### DMARC" not in page
    assert "No DMARC record is suggested on this run" in page
    assert "The answers for this domain's DMARC record do not agree" in page
    assert result_to_row(result)["dmarc_present"] == "unverified"
    # Held back from sentences, kept in the score, and the confidence capped.
    assert any(s.finding.code.startswith("dmarc.") and s.weight > 0 for s in result.scored)
    assert result.confidence < run(weights, authority=FakeAuthority(ZONE)).confidence


def test_unsettled_mx_gives_no_lockdown_spf(weights: Weights) -> None:
    # No SPF and an MX the nameservers dispute: the fallback would be
    # v=spf1 -all, which would stop a domain that does send mail.
    resolver_zone = {**without(APEX_MX), (DOMAIN, "TXT"): ["token=abc"]}
    authority = FakeAuthority(
        resolver_zone, overrides={"ns1.verified.test": {APEX_MX: ZONE[APEX_MX]}}
    )
    result = run(weights, resolver_zone=resolver_zone, authority=authority)
    assert state(result, "MX") == VerificationState.CONFLICT
    page = render_markdown(result)
    assert "v=spf1 -all" not in page
    assert "This domain publishes no MX records" not in page


# ---------------------------------------------------------------------------
# evidence
# ---------------------------------------------------------------------------


ZONES: dict[str, Callable[[], dict[tuple[str, str], list[str]]]] = {
    "full": lambda: ZONE,
    "no dmarc": lambda: without(DMARC),
    "no spf, no dmarc": lambda: without((DOMAIN, "TXT"), DMARC),
    "nothing but mx": lambda: {
        APEX_MX: ZONE[APEX_MX],
        (DOMAIN, "TXT"): ["token=abc"],
    },
}


@pytest.mark.parametrize("name", list(ZONES))
@pytest.mark.parametrize("verify", [False, True])
def test_every_finding_cites_its_dns_answers(
    weights: Weights, name: str, verify: bool
) -> None:
    zone = ZONES[name]()
    result = run(
        weights, resolver_zone=zone, authority=FakeAuthority(zone) if verify else None
    )
    data = result.to_dict()
    observations = data["observations"]
    assert observations, "a run with answers kept none of them"
    for obs in observations:
        assert {"name", "rdtype", "server", "status", "values"} <= set(obs)

    for item in data["findings"] + data["scored_findings"]:
        refs = item["evidence_refs"]
        assert refs, f"{item['code']} cites no evidence"
        assert all(0 <= r < len(observations) for r in refs)
        if verify:
            assert item["verification"]["state"] in {"confirmed", "not_checked"}


def test_confirmed_finding_cites_resolver_and_nameservers(weights: Weights) -> None:
    zone = without(DMARC)
    result = run(weights, resolver_zone=zone, authority=FakeAuthority(zone))
    finding = next(
        f for f in result.findings if f.area == "DMARC" and f.code != CONFLICT_CODE
    )
    assert result.verification_for(finding) == VerificationState.CONFIRMED
    cited = [result.observations[i] for i in result.evidence_for(finding)]

    resolver = [o for o in cited if o.aa is None and o.key == f"{DMARC[0]} TXT"]
    assert (
        resolver and resolver[0].server == "fake" and str(resolver[0].status) == "nxdomain"
    )
    direct = [o for o in cited if o.aa and o.key == f"{DMARC[0]} TXT"]
    assert {o.server.split()[0] for o in direct} == {
        "ns1.verified.test",
        "ns2.verified.test",
    }
    assert all(o.rcode == "NXDOMAIN" for o in direct)

    # The page names the same answers, by question, next to the finding.
    page = render_markdown(result)
    assert f"`{DMARC[0]} TXT` from fake: NXDOMAIN" in page
    assert "Confirmed means at least two of them answered with authority" in page


def test_stored_verified_run_renders_like_the_live_one(weights: Weights) -> None:
    result = run(weights, resolver_zone=without(DMARC), authority=FakeAuthority(ZONE))
    rebuilt = _result_from_payload(result.to_dict())
    assert render_markdown(rebuilt) == render_markdown(result)
    assert [f.code for f in rebuilt.findings].count(CONFLICT_CODE) == 1
    assert rebuilt.to_dict()["observations"] == result.to_dict()["observations"]


# ---------------------------------------------------------------------------
# reading one direct response, offline
# ---------------------------------------------------------------------------


def _response(rcode: int = dns.rcode.NOERROR, aa: bool = True) -> dns.message.Message:
    query = dns.message.make_query(f"{DMARC[0]}.", "TXT")
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if aa:
        response.flags |= dns.flags.AA
    return response


def test_interpret_answer_nxdomain_servfail_referral() -> None:
    answer = _response()
    answer.answer.append(
        dns.rrset.from_text(f"{DMARC[0]}.", 300, "IN", "TXT", '"v=DMARC1; p=reject"')
    )
    got = interpret_authoritative_response("ns1", "192.0.2.1", DMARC[0], "TXT", answer)
    assert (got.outcome, got.aa, got.values, got.ttl) == (
        "answer",
        True,
        ["v=DMARC1; p=reject"],
        300,
    )

    got = interpret_authoritative_response(
        "ns1", "192.0.2.1", DMARC[0], "TXT", _response(dns.rcode.NXDOMAIN)
    )
    assert (got.outcome, got.rcode) == ("nxdomain", "NXDOMAIN")

    got = interpret_authoritative_response(
        "ns1", "192.0.2.1", DMARC[0], "TXT", _response(dns.rcode.SERVFAIL, aa=False)
    )
    assert got.outcome == "servfail"

    referral = _response(aa=False)
    referral.authority.append(
        dns.rrset.from_text(f"{DOMAIN}.", 300, "IN", "NS", "ns9.elsewhere.")
    )
    got = interpret_authoritative_response("ns1", "192.0.2.1", DMARC[0], "TXT", referral)
    assert (got.outcome, got.aa) == ("referral", False)

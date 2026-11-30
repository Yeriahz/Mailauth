"""
tests/test_failure_states.py - a lookup that failed is never reported as missing.

A timeout, a SERVFAIL and a resolver error all return no answer, and "no
answer" is not "no record". The DNS client and the scorer already keep the two
apart. These tests hold the one-pager, the record suggestions and the CSV row
to the same rule.

Every case starts from a domain that really publishes DMARC p=reject with a
reporting address, a DKIM key, MX, TLS-RPT and MTA-STS, then makes one area's
lookups fail. Its control is the same area answering NXDOMAIN, which is what a
genuinely missing record looks like. Anything the failed run says that the
control also says, and the healthy baseline does not, is a claim of absence
made without an answer.

The same rule covers advice. Incomplete evidence must never produce a record
that could hurt a domain if followed: a lockdown for a firm whose MX lookup
failed, a DMARC value for a record that was never read, an SPF record that
drops an include nobody could read. And a stored run must render exactly what
the live run did, because `mailauth report` only ever sees the stored one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

import pytest

from mailauth.cli import UNKNOWN, _result_from_payload, result_to_row
from mailauth.dns_client import DnsResponse, normalise
from mailauth.engine import check_domain
from mailauth.models import DomainResult, Posture, QueryStatus
from mailauth.providers import identify
from mailauth.report import (
    DKIM_PARTIAL_LINE,
    SPF_NEEDS_MX_LINE,
    RecordSuggestion,
    dmarc_rollout,
    render_markdown,
    spf_suggestion,
    supporting_suggestions,
    unobserved_line,
)
from mailauth.scoring import Weights, score
from tests.conftest import RSA_2048_P, FakeResolver

DOMAIN = "protected.test"
Zone = dict[tuple[str, str], list[str]]
Predicate = Callable[[str, str], bool]


def protected_zone(
    dmarc: str = f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}",
) -> Zone:
    """Microsoft 365, with every record this tool reads published and valid."""
    return {
        (DOMAIN, "MX"): ["0 protected-test.mail.protection.outlook.com"],
        ("protected-test.mail.protection.outlook.com", "A"): ["104.47.1.1"],
        (DOMAIN, "TXT"): ["v=spf1 include:spf.protection.outlook.com -all"],
        ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 -all"],
        (f"_dmarc.{DOMAIN}", "TXT"): [dmarc],
        (f"selector1._domainkey.{DOMAIN}", "TXT"): [f"v=DKIM1; k=rsa; p={RSA_2048_P}"],
        (f"_smtp._tls.{DOMAIN}", "TXT"): [f"v=TLSRPTv1; rua=mailto:tlsrpt@{DOMAIN}"],
        (f"_mta-sts.{DOMAIN}", "TXT"): ["v=STSv1; id=20260101000000Z"],
        (DOMAIN, "SOA"): [f"ns1.{DOMAIN}. hostmaster.{DOMAIN}. 1 2 3 4 5"],
    }


AREAS: dict[str, Predicate] = {
    "DMARC": lambda name, rdtype: name == f"_dmarc.{DOMAIN}",
    "MX": lambda name, rdtype: name == DOMAIN and rdtype == "MX",
    "DKIM": lambda name, rdtype: "._domainkey." in name,
    "TLS-RPT": lambda name, rdtype: name == f"_smtp._tls.{DOMAIN}",
    "MTA-STS": lambda name, rdtype: name == f"_mta-sts.{DOMAIN}",
}

CSV_COLUMNS: dict[str, tuple[str, ...]] = {
    "DMARC": ("dmarc_present", "dmarc_policy"),
    "MX": ("mx_count",),
    "DKIM": ("dkim_keys_found",),
    "TLS-RPT": ("tlsrpt",),
    "MTA-STS": ("mtasts",),
}

# The host a record suggestion for each area is published at. MX and DKIM have
# no generated records: MX is never suggested and a DKIM key cannot be made
# from outside, so for those two the rendered-line check is what covers advice.
SUGGESTION_HOSTS = {"DMARC": "_dmarc", "TLS-RPT": "_smtp._tls", "MTA-STS": "_mta-sts"}

# The scored code a genuinely missing record produces. A missing MX scores
# nothing on this zone, so it has no entry and relies on the other checks.
ABSENCE_CODES = {
    "DMARC": "dmarc.absent",
    "DKIM": "dkim.none_found",
    "TLS-RPT": "tlsrpt.absent",
    "MTA-STS": "mtasts.absent",
}

FAILURES = [QueryStatus.TIMEOUT, QueryStatus.SERVFAIL, QueryStatus.ERROR]

# The score summary restates totals, which can coincide between two runs for
# reasons that have nothing to do with the area under test. The review time
# differs whenever two runs straddle a second, which is not a claim either.
SUMMARY_LINE = re.compile(r"^Score \d+|% of this score|^\*\*Reviewed:\*\*")


class InjectingResolver(FakeResolver):
    """FakeResolver, except names matching `hit` fail with `status`."""

    def __init__(
        self,
        zone: Zone,
        hit: Predicate | None = None,
        status: QueryStatus = QueryStatus.TIMEOUT,
        authenticated: bool = False,
    ) -> None:
        super().__init__(zone, authenticated=authenticated)
        self.hit = hit
        self.status = status
        self.injected = 0

    def query(self, name: str, rdtype: str) -> DnsResponse:
        key = (normalise(name), rdtype.upper())
        if self.hit is not None and self.hit(*key):
            self.queries.append(key)
            self.injected += 1
            return DnsResponse(key[0], key[1], self.status, error="injected")
        return super().query(name, rdtype)


@dataclass(frozen=True)
class Run:
    result: DomainResult
    codes: frozenset[str]
    row: dict[str, str]
    text: str
    lines: frozenset[str]
    suggestions: tuple[RecordSuggestion, ...]
    injected: int


def run(
    weights: Weights,
    zone: Zone | None = None,
    hit: Predicate | None = None,
    status: QueryStatus = QueryStatus.TIMEOUT,
    authenticated: bool = False,
) -> Run:
    resolver = InjectingResolver(zone or protected_zone(), hit, status, authenticated)
    result = score(check_domain(resolver, DOMAIN), weights)
    provider = identify(result.mx.hosts)
    text = render_markdown(result)
    return Run(
        result=result,
        codes=frozenset(s.finding.code for s in result.scored if s.weight > 0),
        row=result_to_row(result),
        text=text,
        lines=frozenset(
            line.strip()
            for line in text.splitlines()
            if line.strip() and not SUMMARY_LINE.search(line)
        ),
        suggestions=(
            *spf_suggestion(DOMAIN, result, provider),
            *dmarc_rollout(DOMAIN, result),
            *supporting_suggestions(DOMAIN, result),
        ),
        injected=resolver.injected,
    )


@pytest.mark.parametrize("status", FAILURES, ids=str)
@pytest.mark.parametrize("area", list(AREAS))
def test_a_failed_lookup_is_not_reported_as_missing(
    area: str, status: QueryStatus, weights: Weights
) -> None:
    baseline = run(weights)
    control = run(weights, hit=AREAS[area], status=QueryStatus.NXDOMAIN)
    failed = run(weights, hit=AREAS[area], status=status)

    assert failed.injected, "the injection matched no query, so nothing was tested"
    assert area in failed.result.unobserved_areas

    scored_as_absent = (failed.codes - baseline.codes) & (control.codes - baseline.codes)
    assert not scored_as_absent

    for column in CSV_COLUMNS[area]:
        assert failed.row[column] == UNKNOWN, column

    said_as_absent = (failed.lines - baseline.lines) & (control.lines - baseline.lines)
    assert not said_as_absent, sorted(said_as_absent)

    host = SUGGESTION_HOSTS.get(area)
    offered = [s for s in failed.suggestions if s.host == host]
    assert not offered, offered

    # And the page says what did happen, once, instead of saying nothing.
    assert failed.text.count(unobserved_line(area)) == 1


@pytest.mark.parametrize("area", list(AREAS))
def test_the_control_does_report_the_absence(area: str, weights: Weights) -> None:
    """Without this, an injection that matched nothing would pass every case above."""
    baseline = run(weights)
    control = run(weights, hit=AREAS[area], status=QueryStatus.NXDOMAIN)

    assert control.injected
    assert area not in control.result.unobserved_areas
    for column in CSV_COLUMNS[area]:
        assert control.row[column] not in (UNKNOWN, baseline.row[column]), column
    assert control.lines - baseline.lines, "the control renders no absence at all"
    if area in ABSENCE_CODES:
        assert ABSENCE_CODES[area] in control.codes
    if area in ("DMARC", "TLS-RPT"):
        assert any(s.host == SUGGESTION_HOSTS[area] for s in control.suggestions)


@pytest.mark.parametrize("status", FAILURES, ids=str)
def test_a_failed_dkim_lookup_keeps_the_gate_but_drops_the_claim(
    status: QueryStatus, weights: Weights
) -> None:
    """The enforcing rungs stay gated; only the sentence about signing changes.

    On a p=none domain the rollout offers both enforcing rungs. With no usable
    key it puts a "set up DKIM" step in front of them that says nothing is
    signing. A failed lookup never established that, but it must not loosen the
    gate either: the rungs keep their precondition and their record values.
    """
    zone = protected_zone(dmarc=f"v=DMARC1; p=none; rua=mailto:dmarc@{DOMAIN}")
    control = run(weights, zone, hit=AREAS["DKIM"], status=QueryStatus.NXDOMAIN)
    failed = run(weights, zone, hit=AREAS["DKIM"], status=status)

    claim = "carries no signature"
    gate = "only once DKIM is signing"
    assert claim in control.text and gate in control.text

    assert claim not in failed.text
    assert gate in failed.text
    assert "Before stage 2 - confirm DKIM" in failed.text
    assert [s.value for s in dmarc_rollout(DOMAIN, failed.result)] == [
        s.value for s in dmarc_rollout(DOMAIN, control.result)
    ]


@pytest.mark.parametrize("status", FAILURES, ids=str)
def test_an_unreadable_mx_never_produces_lockdown_advice(
    status: QueryStatus, weights: Weights
) -> None:
    """No SPF and an MX lookup that failed: the domain may well be a live firm.

    The control, an MX that answered NXDOMAIN, is a parked domain and gets the
    lockdown record. The failed run must not: following v=spf1 -all on a domain
    that does send mail makes every message it sends fail SPF.
    """
    zone = protected_zone()
    zone[(DOMAIN, "TXT")] = ["google-site-verification=abc123"]
    control = run(weights, zone, hit=AREAS["MX"], status=QueryStatus.NXDOMAIN)
    failed = run(weights, zone, hit=AREAS["MX"], status=status)

    lockdown = "v=spf1 -all"
    assert control.result.posture == Posture.NON_SENDING
    assert any(s.value == lockdown for s in control.suggestions), (
        "control offers no lockdown"
    )

    assert failed.result.posture == Posture.SENDING
    assert failed.result.score is not None
    assert failed.row["risk"] != "non-sending"
    assert failed.row["posture"] == "sending"
    assert not [s for s in failed.suggestions if s.host == "@"]
    assert lockdown not in failed.text
    assert "does not receive mail" not in failed.text
    assert failed.text.count(SPF_NEEDS_MX_LINE) == 1
    assert "combo.no_authentication_at_all" not in failed.codes


@pytest.mark.parametrize("area", ["DMARC", "DKIM"])
def test_nothing_stands_out_is_not_said_about_records_that_were_not_read(
    area: str, weights: Weights
) -> None:
    zone = protected_zone(dmarc=f"v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@{DOMAIN}")
    zone[(DOMAIN, "MX")].append("10 backup.protected.test")
    zone[("backup.protected.test", "A")] = ["192.0.2.25"]
    clean = run(weights, zone, authenticated=True)
    failed = run(weights, zone, hit=AREAS[area], authenticated=True)

    claim = "SPF, DKIM and DMARC are all published"
    assert claim in clean.text, "the zone is not clean, so this tests nothing"
    assert claim not in failed.text
    assert "not a clean result" in failed.text


# ---------------------------------------------------------------------------
# the SPF include: the sixth area, and the other three of the 18 combinations
# ---------------------------------------------------------------------------

INCLUDE = "spf.protection.outlook.com"


def include_fails(name: str, rdtype: str) -> bool:
    return name == INCLUDE


@pytest.mark.parametrize("status", FAILURES, ids=str)
def test_a_failed_spf_include_is_not_reported_as_missing(
    status: QueryStatus, weights: Weights
) -> None:
    baseline = run(weights)
    control = run(weights, hit=include_fails, status=QueryStatus.NXDOMAIN)
    failed = run(weights, hit=include_fails, status=status)

    assert failed.injected
    # The control is a genuinely dangling include; the failed run never said so.
    assert "spf.unresolved_include" in {f.code for f in control.result.findings}
    assert "spf.unresolved_include" not in {f.code for f in failed.result.findings}

    scored_as_absent = (failed.codes - baseline.codes) & (control.codes - baseline.codes)
    assert not scored_as_absent
    said_as_absent = (failed.lines - baseline.lines) & (control.lines - baseline.lines)
    assert not said_as_absent, sorted(said_as_absent)

    # The count is a floor: never "within limits", always "at least".
    assert not failed.result.spf.lookups_complete
    assert "spf.lookup_limit_ok" not in {f.code for f in failed.result.findings}
    assert "at least" in failed.text
    assert failed.row["spf_lookups"].startswith(">=")
    assert baseline.row["spf_lookups"] == "1"


@pytest.mark.parametrize("status", FAILURES, ids=str)
def test_an_spf_suggestion_never_drops_an_unreadable_include(
    status: QueryStatus, weights: Weights
) -> None:
    """+all is the one case that rewrites the record. The include must survive it."""
    zone = protected_zone()
    zone[(DOMAIN, "TXT")] = [f"v=spf1 include:{INCLUDE} +all"]
    failed = run(weights, zone, hit=include_fails, status=status)

    offered = [s for s in failed.suggestions if s.host == "@"]
    assert offered, "the +all rewrite is the case under test and was not offered"
    for suggestion in offered:
        assert f"include:{INCLUDE}" in suggestion.value, suggestion.value


@pytest.mark.parametrize("status", FAILURES, ids=str)
def test_a_lookup_count_near_the_limit_is_a_floor_when_an_include_failed(
    status: QueryStatus, weights: Weights
) -> None:
    zone = protected_zone()
    names = [f"s{i}.senders.test" for i in range(8)]
    zone[(DOMAIN, "TXT")] = ["v=spf1 " + " ".join(f"include:{n}" for n in names) + " -all"]
    for name in names:
        zone[(name, "TXT")] = ["v=spf1 ip4:192.0.2.0/24 -all"]
    failed = run(weights, zone, hit=lambda n, t: n == names[-1], status=status)

    titles = {f.code: f.title for f in failed.result.findings}
    assert "spf.lookup_limit_near" in titles
    assert "at least" in titles["spf.lookup_limit_near"]


# ---------------------------------------------------------------------------
# harmful remediation from incomplete evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", FAILURES, ids=str)
@pytest.mark.parametrize("published", ["p=reject", "p=none"])
def test_an_unread_dmarc_record_is_never_offered_a_dmarc_value(
    published: str, status: QueryStatus, weights: Weights
) -> None:
    """Offering p=none to a domain already at p=reject would downgrade it."""
    zone = protected_zone(dmarc=f"v=DMARC1; {published}; rua=mailto:dmarc@{DOMAIN}")
    failed = run(weights, zone, hit=AREAS["DMARC"], status=status)

    assert not dmarc_rollout(DOMAIN, failed.result)
    assert not [s for s in failed.suggestions if "v=DMARC1" in s.value]
    assert "Value: v=DMARC1" not in failed.text


ABSENCE_CLAIMS = (
    "No DKIM signing key was found",
    "No DKIM key was found",
    "No DKIM key found",
)


def partial_dkim_cases() -> dict[str, tuple[Zone, Predicate]]:
    m365 = protected_zone()
    del m365[(f"selector1._domainkey.{DOMAIN}", "TXT")]
    unknown = dict(m365)
    unknown[(DOMAIN, "MX")] = ["10 mail.example-host.test"]
    unknown[("mail.example-host.test", "A")] = ["192.0.2.10"]
    unknown[(DOMAIN, "TXT")] = ["v=spf1 a mx -all"]
    return {
        # Microsoft publishes two selectors; one answered NXDOMAIN, one failed.
        "m365-one-of-two": (m365, lambda n, t: n.startswith("selector1._domainkey.")),
        # No provider identified: three generic selectors failed, the rest answered.
        "unknown-provider": (
            unknown,
            lambda n, t: (
                "._domainkey." in n and n.split(".")[0] in ("default", "dkim", "mail")
            ),
        ),
    }


@pytest.mark.parametrize("status", FAILURES, ids=str)
@pytest.mark.parametrize("case", list(partial_dkim_cases()))
def test_a_partial_dkim_sweep_states_no_absence(
    case: str, status: QueryStatus, weights: Weights
) -> None:
    zone, hit = partial_dkim_cases()[case]
    failed = run(weights, zone, hit=hit, status=status)
    control = run(weights, zone, hit=hit, status=QueryStatus.NXDOMAIN)

    assert failed.result.dkim.probe_failures
    # Scoring keeps the low-confidence finding (pinned in test_dkim.py); only
    # the sentences change.
    assert failed.result.dkim.observed
    assert "dkim.none_found" in {s.finding.code for s in failed.result.scored}

    assert any(claim in control.text for claim in ABSENCE_CLAIMS), "control states nothing"
    for claim in ABSENCE_CLAIMS:
        assert claim not in failed.text, claim
        assert claim not in failed.row["all_findings"]
        assert claim not in failed.row["headline"]
    assert "carries no signature" not in failed.text
    assert failed.row["dkim_keys_found"] == UNKNOWN
    assert failed.text.count(DKIM_PARTIAL_LINE) == 1


# ---------------------------------------------------------------------------
# a stored run renders what the live run rendered
# ---------------------------------------------------------------------------


def stored(result: DomainResult) -> DomainResult:
    """What `mailauth report` sees: the run as written to the store, read back."""
    return _result_from_payload(json.loads(json.dumps(result.to_dict())))


def _parked() -> Zone:
    return {
        (DOMAIN, "TXT"): ["google-site-verification=abc123"],
        (DOMAIN, "SOA"): [f"ns1.{DOMAIN}. h.{DOMAIN}. 1 2 3 4 5"],
    }


STORED_CASES: dict[str, tuple[Zone | None, Predicate | None, QueryStatus]] = {
    "healthy": (None, None, QueryStatus.TIMEOUT),
    "parked": (_parked(), None, QueryStatus.TIMEOUT),
    **{
        f"{area}-{status}": (None, predicate, status)
        for area, predicate in {**AREAS, "SPF include": include_fails}.items()
        for status in FAILURES
    },
    **{
        f"partial-dkim-{name}": (zone, hit, QueryStatus.TIMEOUT)
        for name, (zone, hit) in partial_dkim_cases().items()
    },
}


@pytest.mark.parametrize("case", list(STORED_CASES))
def test_a_stored_run_renders_what_the_live_run_rendered(
    case: str, weights: Weights
) -> None:
    zone, hit, status = STORED_CASES[case]
    live = run(weights, zone, hit=hit, status=status).result
    rebuilt = stored(live)

    assert render_markdown(rebuilt) == render_markdown(live)
    assert result_to_row(rebuilt) == result_to_row(live)
    assert rebuilt.unobserved_areas == live.unobserved_areas

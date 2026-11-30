"""
tests/test_effective_policy.py - the policy receivers actually apply.

RFC 9989 section 4.7 makes t=y a receiver rule: "a policy of 'quarantine' will
be applied" to failing mail for p=reject, and "a policy of 'none'" for
p=quarantine, with the same step-down for sp and np. A missing p reads as
p=none; an invalid p reads as p=none when rua holds a valid URI (4.10.1), and
otherwise as no DMARC processing at all. Receivers still on RFC 7489 ignore t.

Protection is counted at the weaker reading (the effective policy). Breakage
risk is counted at the stronger one (the published p), because some receivers
still enforce it.
"""

from __future__ import annotations

import pytest

from mailauth.checks import dmarc
from mailauth.cli import UNKNOWN, result_to_row
from mailauth.engine import check_domain
from mailauth.models import DmarcResult, DomainResult, QueryStatus
from mailauth.scoring import Weights, score
from tests.conftest import RSA_2048_P, FakeResolver


def effective(record: str, record_count: int = 1) -> tuple[str, str, str]:
    result = DmarcResult(
        record=record, record_count=record_count, tags=dmarc.parse_tags(record)
    )
    return (
        result.effective_policy,
        result.effective_subdomain_policy,
        result.effective_nonexistent_policy,
    )


@pytest.mark.parametrize(
    "record,expected",
    [
        ("v=DMARC1; p=reject", ("reject", "reject", "reject")),
        ("v=DMARC1; p=reject; t=y", ("quarantine", "quarantine", "quarantine")),
        ("v=DMARC1; p=reject; t=n", ("reject", "reject", "reject")),
        ("v=DMARC1; p=quarantine", ("quarantine", "quarantine", "quarantine")),
        ("v=DMARC1; p=quarantine; t=y", ("none", "none", "none")),
        ("v=DMARC1; p=Quarantine; t=Y", ("none", "none", "none")),
        ("v=DMARC1; p=none", ("none", "none", "none")),
        ("v=DMARC1; p=none; t=y", ("none", "none", "none")),
        # t=yes is not "y": no step-down.
        ("v=DMARC1; p=reject; t=yes", ("reject", "reject", "reject")),
        # sp and np take the same step-down, and np falls back to sp, then p.
        ("v=DMARC1; p=none; sp=reject; t=y", ("none", "quarantine", "quarantine")),
        ("v=DMARC1; p=reject; sp=none; np=quarantine", ("reject", "none", "quarantine")),
        (
            "v=DMARC1; p=reject; sp=quarantine; np=reject; t=y",
            ("quarantine", "none", "quarantine"),
        ),
        # p missing: p=none (4.7), with or without rua.
        ("v=DMARC1; rua=mailto:d@example.test", ("none", "none", "none")),
        ("v=DMARC1", ("none", "none", "none")),
        ("v=DMARC1; t=y", ("none", "none", "none")),
        # p invalid: p=none with a valid rua, no processing without one (4.10.1).
        ("v=DMARC1; p=block; rua=mailto:d@example.test", ("none", "none", "none")),
        ("v=DMARC1; p=block", ("absent", "absent", "absent")),
        ("v=DMARC1; p=; rua=https://example.test/r", ("absent", "absent", "absent")),
        ("v=DMARC1; p=block; rua=mailto:d@example.test!10m", ("none", "none", "none")),
    ],
)
def test_effective_policy(record: str, expected: tuple[str, str, str]) -> None:
    assert effective(record) == expected


def test_no_record_and_several_records_mean_no_processing() -> None:
    assert DmarcResult().effective_policy == "absent"
    assert effective("v=DMARC1; p=reject", record_count=2) == ("absent", "absent", "absent")


# ---------------------------------------------------------------------------
# scoring: protection at the effective policy
# ---------------------------------------------------------------------------

D = "eff.test"


def zone(dmarc_record: str, dkim: bool = True) -> dict[tuple[str, str], list[str]]:
    z = {
        (D, "MX"): ["10 mail.eff.test", "20 mail2.eff.test"],
        ("mail.eff.test", "A"): ["192.0.2.1"],
        ("mail2.eff.test", "A"): ["192.0.2.2"],
        (D, "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"],
        (f"_dmarc.{D}", "TXT"): [dmarc_record],
        (D, "SOA"): [f"ns1.{D}. h.{D}. 1 2 3 4 5"],
    }
    if dkim:
        z[(f"default._domainkey.{D}", "TXT")] = [f"v=DKIM1; k=rsa; p={RSA_2048_P}"]
    return z


def scored(record: str, weights: Weights, dkim: bool = True) -> DomainResult:
    return score(check_domain(FakeResolver(zone(record, dkim)), D), weights)


RUA = f"rua=mailto:d@{D}"


def policy_weights(result: DomainResult) -> dict[str, int]:
    """The scored dmarc.policy_* findings, ignoring the weight-0 test mode note."""
    return {
        s.finding.code: s.weight
        for s in result.scored
        if s.finding.code.startswith("dmarc.policy_")
        and s.finding.code != "dmarc.policy_test_mode"
    }


@pytest.mark.parametrize(
    "test_mode,equivalent,published_code",
    [
        (
            f"v=DMARC1; p=quarantine; t=y; {RUA}",
            f"v=DMARC1; p=none; {RUA}",
            "dmarc.policy_quarantine",
        ),
        (
            f"v=DMARC1; p=reject; t=y; {RUA}",
            f"v=DMARC1; p=quarantine; {RUA}",
            "dmarc.policy_reject",
        ),
    ],
    ids=["quarantine,t=y scores as none", "reject,t=y scores as quarantine"],
)
@pytest.mark.parametrize("profile", ["default", "accounting", "strict"])
def test_test_mode_scores_at_the_effective_policy(
    test_mode: str, equivalent: str, published_code: str, profile: str
) -> None:
    """The policy finding, code and weight, is the effective policy's, in every profile.

    Other DMARC findings (sp_absent, sp_differs) still read the published p and
    are not part of this comparison.
    """
    from mailauth.scoring import load_weights

    weights = load_weights(profile=profile)
    published = policy_weights(scored(test_mode, weights))
    twin = policy_weights(scored(equivalent, weights))

    assert published == twin
    assert published_code not in published


def test_the_test_mode_finding_names_both_receiver_classes(weights: Weights) -> None:
    result = scored(f"v=DMARC1; p=quarantine; t=y; {RUA}", weights)
    finding = next(
        s.finding for s in result.scored if s.finding.code == "dmarc.policy_none"
    )
    assert "p=quarantine" in finding.title
    assert "RFC 9989" in finding.detail and "RFC 7489" in finding.detail
    assert finding.evidence == {"published": "quarantine", "t": "y", "effective": "none"}


@pytest.mark.parametrize("policy", ["quarantine", "reject"])
def test_breakage_risk_stays_on_the_published_policy(policy: str, weights: Weights) -> None:
    """Receivers still on RFC 7489 enforce p, so the risk is real for them."""
    result = scored(f"v=DMARC1; p={policy}; t=y", weights, dkim=False)
    combos = {f.code: f for f in result.combo}

    assert "combo.enforcing_without_dkim" in combos
    assert "combo.enforcing_without_reporting" in combos
    for code in ("combo.enforcing_without_dkim", "combo.enforcing_without_reporting"):
        assert "RFC 7489" in combos[code].detail
        assert "RFC 9989" in combos[code].detail


def test_without_test_mode_the_combo_copy_is_unchanged(weights: Weights) -> None:
    result = scored("v=DMARC1; p=quarantine", weights, dkim=False)
    for finding in result.combo:
        assert "RFC 9989" not in finding.detail


# ---------------------------------------------------------------------------
# the CSV facts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "record,expected",
    [
        (f"v=DMARC1; p=reject; {RUA}", "reject"),
        (f"v=DMARC1; p=reject; t=y; {RUA}", "quarantine"),
        (f"v=DMARC1; p=quarantine; t=y; {RUA}", "none"),
        ("v=DMARC1; p=block", "absent"),
    ],
)
def test_dmarc_effective_policy_column(
    record: str, expected: str, weights: Weights
) -> None:
    assert result_to_row(scored(record, weights))["dmarc_effective_policy"] == expected


def test_dmarc_effective_policy_column_without_a_record(weights: Weights) -> None:
    z = zone(f"v=DMARC1; p=reject; {RUA}")
    del z[(f"_dmarc.{D}", "TXT")]
    row = result_to_row(score(check_domain(FakeResolver(z), D), weights))
    assert row["dmarc_effective_policy"] == "absent"


def test_dmarc_effective_policy_column_when_dmarc_was_not_read(weights: Weights) -> None:
    resolver = FakeResolver(
        zone(f"v=DMARC1; p=reject; {RUA}"), fail={(f"_dmarc.{D}", "TXT")}
    )
    row = result_to_row(score(check_domain(resolver, D), weights))
    assert row["dmarc_effective_policy"] == UNKNOWN


def spf_row(
    spf: list[str],
    extra: dict[tuple[str, str], list[str]] | None = None,
    fail: set[tuple[str, str]] | None = None,
    weights: Weights | None = None,
) -> dict[str, str]:
    z = zone(f"v=DMARC1; p=reject; {RUA}")
    z[(D, "TXT")] = spf
    z.update(extra or {})
    assert weights is not None
    return result_to_row(score(check_domain(FakeResolver(z, fail=fail), D), weights))


def test_spf_permerror_column(weights: Weights) -> None:
    many = [f"s{i}.senders.test" for i in range(11)]
    extra = {(n, "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"] for n in many}
    over_limit = ["v=spf1 " + " ".join(f"include:{n}" for n in many) + " -all"]
    assert spf_row(over_limit, extra, weights=weights)["spf_permerror"] == "yes"
    assert (
        spf_row(["v=spf1 -all", "v=spf1 a -all"], weights=weights)["spf_permerror"] == "yes"
    )
    assert (
        spf_row(["v=spf1 include:gone.senders.test -all"], weights=weights)["spf_permerror"]
        == "yes"
    )
    assert (
        spf_row(["v=spf1 ip4:192.0.2.0/24 -all"], weights=weights)["spf_permerror"] == "no"
    )
    assert spf_row(["google-site-verification=x"], weights=weights)["spf_permerror"] == "no"
    unreadable = spf_row(
        ["v=spf1 include:slow.senders.test -all"],
        fail={("slow.senders.test", "TXT")},
        weights=weights,
    )
    assert unreadable["spf_permerror"] == UNKNOWN


def test_columns_are_in_the_output_fields() -> None:
    from mailauth.cli import OUTPUT_FIELDS

    assert OUTPUT_FIELDS.index("spf_permerror") == OUTPUT_FIELDS.index("spf_lookups") + 1
    assert (
        OUTPUT_FIELDS.index("dmarc_effective_policy")
        == OUTPUT_FIELDS.index("dmarc_policy") + 1
    )
    assert QueryStatus.TIMEOUT.is_our_fault

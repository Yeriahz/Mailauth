"""
mailauth/report.py - the client-facing one-pager.

This is the artifact that gets handed to a firm, so two rules govern every
string in this module:

  1. It describes what is published in DNS. It does not characterise anyone as
     being in violation of anything, does not name a statute, and does not
     assert consequences it cannot observe. tests/test_language.py enforces this
     mechanically against a forbidden-word list rather than trusting the author.

  2. The records it generates must be correct and copy-pasteable, and the DMARC
     rollout must be staged. Telling a five-person accounting firm to publish
     p=reject on day one will break their mail, and the person who pays for that
     is the client. Stage one is always p=none with a reporting address.
"""

from __future__ import annotations

import html
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .models import (
    Confidence,
    DomainResult,
    Finding,
    NameVerification,
    Posture,
    Severity,
    VerificationState,
)
from .providers import Provider, dns_host_guidance, identify
from .scoring import DEFAULT_WEIGHTS_PATH

# -- how the published DMARC policy is described in "What is published today" --
#
# Two mappings, selected on whether the record is in test mode. The default set
# says what the policy does to mail. On a t=y record that is a claim about
# handling the record explicitly asks receivers not to perform, so the enforcing
# two get an alternative that describes the request rather than the outcome.
#
# Only quarantine and reject appear in the test mode set. DmarcResult's
# policy_test_mode property reads the t tag alone and is therefore True on a
# p=none record with t=y as well - a lookup that misses falls back to the
# default line, which is correct there: p=none asks for nothing, so there is
# nothing for t=y to withhold.
POLICY_STATE = {
    "none": "monitor only - failing mail is still delivered normally",
    "quarantine": "quarantine - failing mail is treated as suspicious",
    "reject": "reject - failing mail is refused",
}
# RFC 9989 section 4.7: with t=y, receivers that implement it apply one step
# less than the published policy. Receivers still on RFC 7489 ignore t=y. Both
# classes are named, because a sentence true of one is false of the other.
POLICY_STATE_TEST_MODE = {
    "quarantine": (
        "quarantine, test mode - receivers that implement RFC 9989 apply p=none "
        "while t=y is set, so failing mail is delivered normally; receivers still "
        "on RFC 7489 ignore t=y and treat it as suspicious"
    ),
    "reject": (
        "reject, test mode - receivers that implement RFC 9989 quarantine failing "
        "mail instead of refusing it while t=y is set; receivers still on RFC 7489 "
        "ignore t=y and refuse it"
    ),
}


@dataclass(frozen=True)
class Rollout:
    """How the report stages a DMARC deployment. Loaded from configuration."""

    monitor_weeks: int = 2
    quarantine_weeks: int = 2


def load_rollout(path: Path | None = None) -> Rollout:
    """Read the rollout staging from the config file.

    Lives alongside the weights because that is where this tool's numbers live,
    but it is not scoring: it changes what the report advises, never what a
    domain scores, which is why it is not part of the weights digest.
    """
    path = path or DEFAULT_WEIGHTS_PATH
    try:
        with path.open("rb") as handle:
            section = tomllib.load(handle).get("rollout", {})
    except (FileNotFoundError, tomllib.TOMLDecodeError):
        return Rollout()
    return Rollout(
        monitor_weeks=int(section.get("monitor_weeks", 2)),
        quarantine_weeks=int(section.get("quarantine_weeks", 2)),
    )


@dataclass(frozen=True)
class RecordSuggestion:
    """One DNS record to publish, in the three fields every DNS panel asks for."""

    host: str
    rtype: str
    value: str
    note: str = ""
    stage: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "host": self.host,
            "type": self.rtype,
            "value": self.value,
            "note": self.note,
            "stage": self.stage,
        }


# -- areas a run failed to observe -------------------------------------------
#
# A lookup that timed out, was refused or errored returned no answer, and "no
# answer" is not "no record". DomainResult.unobserved_areas is the one place
# that decides which areas are in that state, so every rendering below reads it
# rather than re-deriving it: an area in the set gets the line built here and no
# absence sentence, record value, rollout or setup step. Re-running is the only
# honest next step for an area nothing was learned about.
UNOBSERVED_NOUNS = {
    "DMARC": "DMARC record",
    "MX": "MX records",
    "DKIM": "DKIM keys",
    "TLS-RPT": "TLS-RPT record",
    "MTA-STS": "MTA-STS record",
}


def unobserved(result: DomainResult) -> set[str]:
    """The areas this page may say nothing definite about.

    DomainResult's own list, plus DKIM when the sweep was partial: scored, but
    not complete enough to tell a client that no key exists.
    """
    missing = set(result.unobserved_areas)
    if not result.dkim.can_state_absence:
        missing.add("DKIM")
    return missing


# A sweep where the provider's selectors answered but others did not. The plain
# unobserved line would say the lookup failed, which is only partly true.
DKIM_PARTIAL_LINE = (
    "Some of the DKIM lookups failed rather than returning an answer, so whether "
    "this domain publishes a key is not known yet. Re-run the review before "
    "relying on this page."
)

# Shown in place of an SPF record when there is none and the MX lookup failed:
# the record depends on who handles the mail, which that lookup would show.
SPF_NEEDS_MX_LINE = (
    "No SPF record can be suggested yet. The right record depends on which "
    "service handles this domain's mail, and the MX lookup that would show it "
    "failed on this run. Re-run the review first."
)


def unobserved_line(area: str) -> str:
    """The plain-language line that stands in for an area that was not observed."""
    noun = UNOBSERVED_NOUNS.get(area, f"{area} record")
    return (
        f"The lookup for this domain's {noun} failed rather than returning an "
        f"answer, so nothing can be said about it yet. Re-run the review before "
        f"relying on this page."
    )


# -- records the domain's own nameservers did not settle (--verify) ------------
#
# A run with a verifier asks the domain's nameservers directly for the records
# the findings rest on. Where they disagree with each other or with the
# resolver, or too few of them answer with authority, what this page says about
# that record is not established, and a record value built on top of it could
# undo something the domain already has. Those areas keep their description,
# get a line saying it is unverified, and get no suggested record. A run without
# a verifier has no verification at all, and every function below returns what
# it always returned.
VERIFIED_NOUNS = {
    "SPF": "SPF record",
    "DMARC": "DMARC record",
    "MX": "MX records",
    "TLS-RPT": "TLS-RPT record",
    "MTA-STS": "MTA-STS record",
}


def unsettled(result: DomainResult, area: str) -> bool:
    """True when the domain's nameservers did not confirm what `area` rests on."""
    return area in result.unsettled_areas


def unsettled_line(item: NameVerification) -> str:
    """The line that marks one area's description as unverified."""
    noun = VERIFIED_NOUNS.get(item.area, "record")
    if item.area == "MX":
        held = " The SPF advice below is built from them, so it is held back too."
    elif item.area in ("SPF", "DMARC", "TLS-RPT"):
        held = " Nothing is suggested for it below until that is settled."
    else:
        held = ""
    if item.state == VerificationState.CONFLICT:
        return (
            f"The answers for this domain's {noun} do not agree: {item.reason}. "
            f"Treat what this page says about it as unverified.{held}"
        )
    return (
        f"This domain's {noun} could not be confirmed against its own nameservers, "
        f"because {item.reason}. Treat what this page says about it as "
        f"unverified.{held}"
    )


def held_back_lines(result: DomainResult) -> list[str]:
    """Say which records are not suggested because they were not settled."""
    lines: list[str] = []
    if unsettled(result, "MX") and not unsettled(result, "SPF"):
        lines.append(
            "No SPF record is suggested on this run: it would be built from the MX "
            "records, and those could not be settled against the domain's own "
            "nameservers."
        )
    for area in ("SPF", "DMARC", "TLS-RPT"):
        if unsettled(result, area):
            lines.append(
                f"No {VERIFIED_NOUNS[area]} is suggested on this run, because what the "
                f"domain publishes for it could not be settled against its own "
                f"nameservers. Re-run the review once they agree."
            )
    return lines


def strip_test_mode_tag(record: str) -> str:
    """Return `record` with its t tag removed and every other byte left alone.

    The record handed to a client here is theirs, minus one tag. Regenerating a
    canonical record instead would silently drop whatever else they publish -
    an adkim, a ruf, a second rua, a size limit on the one they have - and the
    client pastes it in without knowing what left. Splitting on the separator
    and dropping the one part keeps tag order, spacing and value case exactly as
    published.

    Every t tag goes, not only the first: a record with two of them is malformed,
    and leaving the duplicate behind would leave the domain in test mode.
    """
    parts = [part for part in record.split(";") if not _is_test_mode_tag(part)]
    return ";".join(parts)


def _is_test_mode_tag(part: str) -> bool:
    """True for one `t=...` element of a DMARC record, in any case or spacing."""
    key, separator, _ = part.strip().partition("=")
    return bool(separator) and key.strip().lower() == "t"


def dmarc_rollout(domain: str, result: DomainResult) -> list[RecordSuggestion]:
    """Build the staged DMARC rollout appropriate to where this domain already is.

    A domain already at p=quarantine does not need to be told to go back to
    p=none. The rollout starts from the current state and describes the next
    step, then the one after.

    A run that could not read the DMARC record has no current state to start
    from, so it gets no rollout at all. Starting it at p=none would hand a
    domain already at p=reject a record that undoes its policy.
    """
    if "DMARC" in unobserved(result):
        return []
    # The same reasoning for a record the domain's own nameservers did not
    # settle: the rollout would start from a state nobody has established.
    if unsettled(result, "DMARC"):
        return []
    rollout = load_rollout()
    policy = result.dmarc.policy
    has_rua = bool(result.dmarc.tags.get("rua"))
    reporting = f"rua=mailto:dmarc@{domain}"

    # The same predicate the interaction set uses at engine.py:71, so the advice
    # and combo.enforcing_without_dkim cannot disagree about whether this domain
    # has DKIM. `any_key_found` is bool(usable_keys), so a delegation resolving
    # to nothing counts as no key, and `observed` is False on a wildcard zone
    # where nothing can be established either way.
    #
    # Both enforcing rungs are gated, not only the last one: `enforcing` at
    # engine.py:66 is policy in ("quarantine", "reject"), so a domain that
    # reaches stage 2 without signing is already in the critical state and sits
    # there for the whole quarantine period before stage 3 is even offered.
    dkim_ready = result.dkim.any_key_found and result.dkim.observed
    signing_caveat = (
        " Do not publish this until the DKIM step below is done and the reports "
        "show your mail carrying a valid signature. SPF does not survive "
        "forwarding: when a message is forwarded the forwarding server becomes "
        "the sender and SPF stops matching, and with no signature to fall back on "
        "the message fails DMARC. Enforcing before then risks your own forwarded "
        "mail being held or refused."
    )
    caveat_suffix = "" if dkim_ready else ", and only once DKIM is signing"

    suggestions: list[RecordSuggestion] = []

    if policy not in ("none", "quarantine", "reject"):
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=none; {reporting}; fo=1;",
                stage=f"Stage 1 - now, then leave for {rollout.monitor_weeks} weeks",
                note=(
                    "p=none changes nothing about how mail is delivered. Its only job "
                    "is to start the flow of aggregate reports, which show every "
                    "service currently sending as this domain. Publishing an enforcing "
                    "policy before reading those reports is what breaks mail, because "
                    "there is almost always a sender nobody remembered."
                ),
            )
        )
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=quarantine; sp=quarantine; {reporting}; fo=1;",
                stage=(
                    f"Stage 2 - after {rollout.monitor_weeks} weeks of clean "
                    f"reports{caveat_suffix}"
                ),
                note=(
                    "Move here only once the reports show every legitimate sender "
                    "passing. Failing mail is then treated as suspicious rather than "
                    "delivered normally." + ("" if dkim_ready else signing_caveat)
                ),
            )
        )
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=reject; sp=reject; {reporting}; fo=1;",
                stage=(
                    f"Stage 3 - after a further {rollout.quarantine_weeks} "
                    f"weeks{caveat_suffix}"
                ),
                note=(
                    "The end state. Mail that fails authentication is refused rather "
                    "than delivered." + ("" if dkim_ready else signing_caveat)
                ),
            )
        )
        return suggestions

    if policy == "none":
        if not has_rua:
            suggestions.append(
                RecordSuggestion(
                    host="_dmarc",
                    rtype="TXT",
                    value=f"v=DMARC1; p=none; {reporting}; fo=1;",
                    stage="Do this first",
                    note=(
                        "The existing record has no reporting address, so no data is "
                        "being collected. Adding one changes nothing about delivery "
                        "and is what makes every later step safe."
                    ),
                )
            )
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=quarantine; sp=quarantine; {reporting}; fo=1;",
                stage=(
                    f"Next - after {rollout.monitor_weeks} weeks of clean "
                    f"reports{caveat_suffix}"
                ),
                note=(
                    "Move here once the aggregate reports show every legitimate sender "
                    "passing. If a sender is still failing, fix that sender first."
                    + ("" if dkim_ready else signing_caveat)
                ),
            )
        )
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=reject; sp=reject; {reporting}; fo=1;",
                stage=(
                    f"Then - after a further {rollout.quarantine_weeks} "
                    f"weeks{caveat_suffix}"
                ),
                note=("" if dkim_ready else signing_caveat.strip()),
            )
        )
        return suggestions

    # -- test mode ---------------------------------------------------------
    # Only quarantine and reject reach this line; the two branches above return.
    # A domain here publishes an enforcing policy and asks receivers not to apply
    # it, so the next step is not the next policy - it is removing the tag, and
    # nothing above it in the ladder says so.
    #
    # Which step depends on dkim_ready, read here and not modified: on a domain
    # with no usable key, removing t=y is what makes the published policy apply
    # to the receivers that were honouring the tag, so a step handing over the
    # record with the tag gone is advice to widen enforcement on mail nothing
    # signs. It does not follow that the tag is protecting that mail today - a
    # receiver still on RFC 7489 ignores t and enforces already, which is why the
    # note below says "may already be refused" rather than crediting the tag with
    # keeping anything. The two branches are opposite instructions, not the same
    # instruction with a caveat, which is why this one place selects rather than
    # qualifies. The escalation rungs below keep their qualify-don't-suppress
    # behaviour untouched.
    #
    # The "not yet" step carries the record already published, unchanged.
    # RecordSuggestion has no way to express a step with no record - the
    # Host/Type/Value block in _render_record is unconditional - and the closest
    # honest thing inside the existing structure is to show what is already there
    # and say to leave it alone. Pasting it back changes nothing.
    #
    # `record` is None only when a DmarcResult was assembled without one, which
    # no live check produces; there is nothing to strip a tag from in that case.
    published = result.dmarc.record
    if published and result.dmarc.policy_test_mode:
        if dkim_ready:
            suggestions.append(
                RecordSuggestion(
                    host="_dmarc",
                    rtype="TXT",
                    value=strip_test_mode_tag(published),
                    stage=f"First - remove the t=y tag{caveat_suffix}",
                    note=(
                        f"The record carries t=y, which asks receivers not to apply the "
                        f"published policy while the domain owner is testing. Removing "
                        f"that tag is the step that puts p={policy} into effect. It is "
                        f"not a change of policy: the value above is the current record "
                        f"with the one tag taken out and everything else left as it is."
                        + ("" if dkim_ready else signing_caveat)
                    ),
                )
            )
        else:
            # No reports are coming to a domain with no rua, so the usual "until
            # the reports show it passing DKIM" cannot be promised to it. The
            # missing address is already reported as dmarc.no_rua from the checks
            # layer; only the sentence changes here.
            until = (
                "leave it as it is until outbound mail is signed and the reports "
                "show it passing DKIM"
                if has_rua
                else "leave it as it is until outbound mail is signed"
            )
            suggestions.append(
                RecordSuggestion(
                    host="_dmarc",
                    rtype="TXT",
                    value=published,
                    stage="Not yet - keep the t=y tag until DKIM is signing",
                    note=(
                        f"The record carries t=y, which asks receivers not to apply "
                        f"p={policy} while the domain owner is testing. Receivers that "
                        f"have not implemented RFC 9989 ignore that tag and apply "
                        f"p={policy} as published, so some forwarded mail may already be "
                        f"refused - a reason to finish the DKIM step below sooner, not a "
                        f"reason to relax. The value above is what is published today; "
                        f"{until}. Removing the tag then is what makes the "
                        f"policy apply everywhere."
                    ),
                )
            )
            # A domain told to keep the brake on gets this rung and no others.
            # Falling through reaches the escalation and repair branches below,
            # whose values carry no t tag at all - so the page would say keep the
            # tag, then hand over records with it gone. Those branches are left
            # exactly as they are for every other domain; they are simply never
            # reached from here.
            return suggestions

    if policy == "quarantine":
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=reject; sp=reject; {reporting}; fo=1;",
                stage=(
                    f"Next - after {rollout.quarantine_weeks} weeks of clean "
                    f"reports{caveat_suffix}"
                ),
                note=(
                    (
                        # Same reason as the published-policy line in
                        # _plain_state, and the same predicate: "already moves"
                        # states that the existing quarantine is being applied,
                        # which is exactly what t=y asks receivers not to do.
                        "The remaining step. The record already asks for failing mail "
                        "to be kept out of the inbox, though t=y asks receivers not to "
                        "act on that yet; reject asks for it not to be accepted at all."
                        if result.dmarc.policy_test_mode
                        else "The remaining step. Quarantine already moves failing mail "
                        "out of the inbox; reject stops it being accepted at all."
                    )
                    + ("" if dkim_ready else signing_caveat)
                ),
            )
        )
        return suggestions

    # Already at reject: the only suggestions left are repairs to the tags.
    tags = result.dmarc.tags
    if not has_rua:
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=reject; sp=reject; {reporting}; fo=1;",
                stage="Repair",
                note=(
                    "The policy is already at its end state but no reports are being "
                    "collected, so there is no visibility into what it is refusing."
                ),
            )
        )
    elif tags.get("pct", "100") != "100":
        existing_rua = tags.get("rua", f"mailto:dmarc@{domain}")
        suggestions.append(
            RecordSuggestion(
                host="_dmarc",
                rtype="TXT",
                value=f"v=DMARC1; p=reject; sp=reject; rua={existing_rua}; fo=1;",
                stage="Repair",
                note=(
                    f"The record reads as p=reject but carries pct={tags.get('pct')}, "
                    f"which asks receivers to apply that policy to only part of the "
                    f"mail stream. The replacement above removes the tag rather than "
                    f"setting it to 100. Two reasons: the current DMARC standard "
                    f"removed pct altogether, so a receiver following it ignores the "
                    f"tag whatever its value; and receivers never implemented it "
                    f"consistently while it existed, so the share of mail actually "
                    f"covered was never the number in the record. Removing it makes "
                    f"the published policy and the enforced policy the same thing."
                ),
            )
        )
    return suggestions


def spf_suggestion(
    domain: str, result: DomainResult, provider: Provider | None
) -> list[RecordSuggestion]:
    """Suggest an SPF record, using the detected provider's documented include."""
    suggestions: list[RecordSuggestion] = []

    if not result.spf.records and "MX" in unobserved(result):
        # With no provider to build from, the fallback below is v=spf1 -all,
        # which is only right for a domain that sends no mail - and whether
        # this one does is exactly what the failed MX lookup would have shown.
        return suggestions

    # Unsettled SPF has no current state to build from, and unsettled MX leaves
    # the provider unknown: with no provider the suggestion is the lock-down
    # `v=spf1 -all`, which would stop a domain that does receive and send mail.
    if unsettled(result, "SPF") or unsettled(result, "MX"):
        return suggestions

    if not result.spf.records:
        if provider and provider.spf_record:
            suggestions.append(
                RecordSuggestion(
                    host="@",
                    rtype="TXT",
                    value=provider.spf_record,
                    note=(
                        f"Built for {provider.name}, which is what the MX records point "
                        f"at. If any other service sends mail as this domain - a "
                        f"payroll provider, a marketing platform, tax software - its "
                        f"include goes in before the -all. Start with ~all instead of "
                        f"-all if there is any doubt about the full list of senders."
                    ),
                )
            )
        else:
            suggestions.append(
                RecordSuggestion(
                    host="@",
                    rtype="TXT",
                    value="v=spf1 -all",
                    note=(
                        "This domain has no detected mail provider. If it sends no mail "
                        "at all, this record is complete as written and states that "
                        "nobody is authorised to send as it. If it does send, each "
                        "sending service's include goes in before the -all."
                    ),
                )
            )
        return suggestions

    if len(result.spf.records) > 1:
        suggestions.append(
            RecordSuggestion(
                host="@",
                rtype="TXT",
                value=result.spf.records[0],
                note=(
                    f"There are currently {len(result.spf.records)} SPF records. Only "
                    f"one may exist. Merge the mechanisms from all of them into a "
                    f"single record and delete the others; the value shown here is the "
                    f"first one as a starting point, not a merged result."
                ),
            )
        )

    if result.spf.all_qualifier == "+":
        merged = result.spf.records[0].rsplit("+all", 1)[0].strip() + " -all"
        suggestions.append(
            RecordSuggestion(
                host="@",
                rtype="TXT",
                value=merged,
                note=(
                    "The current record ends in +all, which states that any host may "
                    "send as this domain. The value shown is the existing record with "
                    "that changed to -all."
                ),
            )
        )

    return suggestions


def dkim_suggestion(result: DomainResult, provider: Provider | None) -> list[str]:
    """Return prose instructions for DKIM, never a generated record.

    A DKIM record cannot be generated from outside: the key is produced by the
    mail provider. The only honest output is where to go and press the button.
    """
    if result.dkim.wildcard:
        return [
            "A wildcard DNS record under this domain makes it impossible to tell from "
            "outside whether DKIM is set up, because every name asked for returns an "
            "answer. Checking this needs access to the domain's DNS."
        ]
    if result.dkim.any_key_found:
        found = ", ".join(k.selector for k in result.dkim.usable_keys)
        return [f"A DKIM key is already published on: {found}."]
    if not result.dkim.can_state_absence and not result.dkim.published_something:
        # The probes that could have answered failed, so there is no state to
        # describe and no step to give: setup instructions here would assume a
        # key is missing. Kept as one line, not dropped, because the DMARC
        # stages above point at this section. A partial sweep is the same case:
        # a key at a selector that never answered was never ruled out.
        return [
            "Nothing can be suggested for DKIM yet, because the lookup failed on "
            "this run. Re-run the review before acting on anything that depends "
            "on it."
        ]

    lines: list[str] = []
    if result.dkim.revoked_keys:
        selectors = ", ".join(k.selector for k in result.dkim.revoked_keys)
        lines.append(
            f"The key at {selectors} has been revoked, so nothing is signing mail "
            f"through it. If a key rotation was started and not finished, completing "
            f"it at the mail provider restores signing. If the sender behind this "
            f"selector was retired on purpose, the record can be removed."
        )
    elif result.dkim.unreadable_keys:
        selectors = ", ".join(k.selector for k in result.dkim.unreadable_keys)
        lines.append(
            f"A key record is published at {selectors} but cannot be read, so it "
            f"needs replacing rather than adding. Generate a fresh key at the mail "
            f"provider and paste the value in as a single unbroken string, without "
            f"quotation marks around it - the panel adds those itself."
        )
    elif result.dkim.delegations_without_key:
        selectors = ", ".join(k.selector for k in result.dkim.delegations_without_key)
        lines.append(
            f"The DNS side of DKIM is already in place at {selectors}, pointing at "
            f"the mail provider. What is missing is the key at the other end, which "
            f"is switched on in the provider's admin area. No DNS change is needed "
            f"for this step."
        )
    else:
        lines.append(
            f"No DKIM key was found on the {len(result.dkim.selectors_tried)} "
            f"selectors tried. Selectors cannot be listed from outside a domain, so "
            f"this is not proof that no key exists - it means none was found at the "
            f"names checked."
        )
    if provider and provider.dkim_setup:
        if provider.setup_verified:
            lines.append(f"For {provider.name}: {provider.dkim_setup}")
        else:
            # Not checked against current vendor documentation, so it is offered
            # as a description of where this lived rather than as a step to
            # follow. A wrong menu path under our name costs more than silence.
            lines.append(
                f"For {provider.name}, this was last documented as: "
                f"{provider.dkim_setup} Vendor admin areas change, so confirm the "
                f"current location rather than following this verbatim."
            )
    else:
        lines.append(
            "DKIM keys are generated by whichever service sends the mail, then "
            "published in DNS. The setting is usually under a heading like "
            "authentication, DKIM, or email signing in that service's admin area."
        )
    lines.append("Selectors tried: " + ", ".join(result.dkim.selectors_tried) + ".")
    return lines


def supporting_suggestions(domain: str, result: DomainResult) -> list[RecordSuggestion]:
    """Records worth adding once DMARC, SPF and DKIM are in order."""
    suggestions: list[RecordSuggestion] = []
    if result.posture != Posture.SENDING:
        return suggestions
    if (
        not result.extras.tlsrpt.present
        and "TLS-RPT" not in unobserved(result)
        and not unsettled(result, "TLS-RPT")
    ):
        suggestions.append(
            RecordSuggestion(
                host="_smtp._tls",
                rtype="TXT",
                value=f"v=TLSRPTv1; rua=mailto:tlsrpt@{domain}",
                note=(
                    "Asks sending servers to report failures to negotiate TLS when "
                    "delivering here. Optional, and worth doing after the three above."
                ),
            )
        )
    return suggestions


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------


def _plain_state(result: DomainResult) -> list[str]:
    """Describe what is currently published, in ordinary language."""
    lines: list[str] = []
    missing = unobserved(result)
    # Areas --verify did not confirm. A description of a record that is there
    # stays and is marked unverified; a sentence saying a record is absent is
    # replaced outright, because that absence is exactly what is not settled.
    doubt = {
        item.area: unsettled_line(item)
        for item in (result.verification.names if result.verification else [])
        if item.area in result.unsettled_areas
    }

    if "MX" in doubt and not (result.mx.null_mx or result.mx.targets):
        lines.append(doubt.pop("MX"))
    elif result.mx.null_mx:
        lines.append(
            "This domain publishes a null MX record, which states that it receives no mail."
        )
    elif result.mx.targets:
        provider = result.mx.provider or result.mx.targets[0].host
        lines.append(f"Mail for this domain is handled by {provider}.")
    elif "MX" in missing:
        lines.append(unobserved_line("MX"))
    else:
        lines.append("This domain publishes no MX records, so it does not receive mail.")
    if "MX" in doubt:
        lines.append(doubt.pop("MX"))

    if "SPF" in doubt and not result.spf.records:
        lines.append(doubt.pop("SPF"))
    elif not result.spf.records:
        lines.append(
            "There is no SPF record, so nothing states which servers are allowed to send mail using this domain."
        )
    elif len(result.spf.records) > 1:
        lines.append(
            f"There are {len(result.spf.records)} SPF records. Only one is allowed, and "
            f"a receiving server that finds several stops evaluating SPF for this "
            f"domain entirely."
        )
    else:
        ending = {
            "-": "It ends in -all, which asks receivers to reject mail from anywhere else.",
            "~": "It ends in ~all, which asks receivers to treat mail from anywhere else as suspicious.",
            "?": "It ends in ?all, which asks nothing of receivers for mail from anywhere else.",
            "+": "It ends in +all, which states that any server on the internet may send as this domain.",
        }.get(
            result.spf.all_qualifier or "",
            "It has no terminal all mechanism, so the result for anywhere else is neutral.",
        )
        if result.spf.lookups_complete:
            budget = (
                f"It uses {result.spf.lookups} of the 10 DNS lookups a record is allowed."
            )
        else:
            # An unreadable include was never counted, so the total is a floor.
            budget = (
                f"It uses at least {result.spf.lookups} of the 10 DNS lookups a record "
                f"is allowed. An include could not be read on this run, so the full "
                f"count is not known yet."
            )
        lines.append(
            f"There is an SPF record listing the authorised senders. {ending} {budget}"
        )
    if "SPF" in doubt:
        lines.append(doubt.pop("SPF"))

    if "DMARC" in missing:
        lines.append(unobserved_line("DMARC"))
    elif "DMARC" in doubt and not result.dmarc.record:
        lines.append(doubt.pop("DMARC"))
    elif not result.dmarc.record:
        lines.append(
            "There is no DMARC record. Nothing tells receiving servers what to do with "
            "mail that claims to be from this domain and fails the checks above, and "
            "no reports are collected showing who is sending as this domain."
        )
    else:
        policy_text = POLICY_STATE.get(result.dmarc.policy, "no valid policy setting")
        # A record in test mode asks receivers not to apply the policy it
        # publishes, so a line saying what that policy does to mail describes
        # something that may not be happening anywhere. The same property the
        # DMARC check reads, so the page and the findings cannot disagree.
        #
        # p=none and an invalid p fall through to the line above: the test mode
        # entries cover only the two enforcing policies, and on p=none there is
        # nothing being applied for t=y to withhold.
        if result.dmarc.policy_test_mode:
            policy_text = POLICY_STATE_TEST_MODE.get(result.dmarc.policy, policy_text)
        reporting = (
            f"Reports are sent to {result.dmarc.tags['rua']}."
            if result.dmarc.tags.get("rua")
            else "No reporting address is set, so no reports are collected."
        )
        lines.append(f"There is a DMARC record set to {policy_text}. {reporting}")
    if "DMARC" in doubt:
        lines.append(doubt.pop("DMARC"))

    if result.dkim.wildcard:
        lines.append(
            "DKIM cannot be assessed from outside this domain, because a wildcard DNS "
            "record makes every name asked for return an answer."
        )
    else:
        lines.extend(_dkim_state_lines(result))

    # Nothing above describes these two unless a lookup failed: their absence
    # is reported in the observations, which a failed lookup no longer feeds.
    for area in ("TLS-RPT", "MTA-STS"):
        if area in missing:
            lines.append(unobserved_line(area))
        elif area in doubt:
            lines.append(doubt.pop(area))

    return lines


def _dkim_state_lines(result: DomainResult) -> list[str]:
    """Describe DKIM in plain language, keeping the three states apart.

    A usable key, a published record nobody can read, and a delegation with
    nothing behind it are three different conversations with a client. Folding
    the last two into the first is how a firm gets told they have DKIM when
    nothing is signing their mail.
    """
    dkim = result.dkim
    usable = dkim.usable_keys
    unreadable = dkim.unreadable_keys
    revoked = dkim.revoked_keys
    delegations = dkim.delegations_without_key
    lines: list[str] = []

    if usable:
        found = ", ".join(k.selector for k in usable)
        bits = [str(k.bits) for k in usable if k.bits]
        size = f" The key is {bits[0]} bits." if bits else ""
        plural = "keys are" if len(usable) > 1 else "key is"
        lines.append(f"A DKIM signing {plural} published on the selector {found}.{size}")
    elif not dkim.observed and not dkim.published_something:
        # Nothing was retrieved because the probes that mattered failed, which
        # is not the same as nothing being there. Wildcard zones never reach
        # this function; the caller describes them.
        lines.append(unobserved_line("DKIM"))
    elif not dkim.can_state_absence and not dkim.published_something:
        # Scored, but some probes never answered, and a key at one of those
        # names was never ruled out.
        lines.append(DKIM_PARTIAL_LINE)
    elif not dkim.published_something:
        # Only say nothing was found when nothing was in fact retrieved. A
        # malformed or withdrawn key is something, and saying otherwise here
        # would contradict the findings section directly below it.
        lines.append(
            f"No DKIM signing key was found on the {len(dkim.selectors_tried)} "
            f"selector names checked. Selector names cannot be listed from outside a "
            f"domain, so this does not prove that no key exists."
        )

    if revoked:
        selectors = ", ".join(k.selector for k in revoked)
        has = "have" if len(revoked) > 1 else "has"
        plural = "records" if len(revoked) > 1 else "record"
        lines.append(
            f"The key {plural} at the selector {selectors} {has} been withdrawn: the "
            f"record is still published, but the key value in it is empty, which tells "
            f"receiving servers the key is no longer valid. Mail signed with it fails. "
            f"This is the expected state for a short period during a key rotation, and "
            f"a gap if it stays this way."
        )

    if unreadable:
        selectors = ", ".join(k.selector for k in unreadable)
        plural = "records are" if len(unreadable) > 1 else "record is"
        lines.append(
            f"A key {plural} published at the selector {selectors}, but it cannot be "
            f"read: the key value in it is malformed. A receiving server that looks "
            f"there gets nothing it can check a signature against, so this selector "
            f"protects nothing at present."
        )

    if delegations:
        selectors = ", ".join(k.selector for k in delegations)
        count = len(delegations)
        plural = "selectors" if count > 1 else "selector"
        lines.append(
            f"{count} {plural} ({selectors}) point at another name using a CNAME "
            f"record, but no key is published at the far end. This is the state a "
            f"domain is left in when the DKIM records are added and the key is never "
            f"generated at the mail provider."
        )

    return lines


# How many answers one finding's evidence line names before deferring to the
# JSON output, which always carries every one.
EVIDENCE_SHOWN = 4
EVIDENCE_VALUE_CHARS = 60


def _evidence_item(result: DomainResult, index: int) -> str:
    """One observation, named by its question rather than its position.

    Positions shift whenever an earlier lookup is skipped, so a line that cited
    them would change for reasons that have nothing to do with this answer.
    """
    obs = result.observations[index]
    said = str(obs.status).upper()
    if obs.values:
        value = obs.values[0]
        if len(value) > EVIDENCE_VALUE_CHARS:
            value = value[: EVIDENCE_VALUE_CHARS - 3] + "..."
        more = f" (+{len(obs.values) - 1})" if len(obs.values) > 1 else ""
        said = f"{said} `{value}`{more}"
    return f"`{obs.key}` from {obs.server}: {said}"


def evidence_line(result: DomainResult, finding: Finding) -> str:
    """The DNS answers one finding rests on, for the page. Empty when none."""
    refs = [r for r in result.evidence_for(finding) if 0 <= r < len(result.observations)]
    if not refs:
        return ""
    shown = [_evidence_item(result, r) for r in refs[:EVIDENCE_SHOWN]]
    extra = len(refs) - len(shown)
    tail = f"; and {extra} more answers, listed in the JSON output" if extra > 0 else ""
    return "Evidence: " + "; ".join(shown) + tail + "."


def _observations(result: DomainResult) -> list[tuple[str, str, str]]:
    """The gaps, phrased as observations, worst first, each with its evidence."""
    out: list[tuple[str, str, str]] = []
    for item in result.stated_findings:
        if item.weight <= 0:
            continue
        if item.finding.severity == Severity.OK:
            continue
        suffix = ""
        if item.finding.confidence == Confidence.LOW:
            suffix = " (this one is inferred rather than directly observed)"
        out.append(
            (
                item.finding.title + suffix,
                item.finding.detail,
                evidence_line(result, item.finding),
            )
        )
    return out


def render_markdown(result: DomainResult, firm_name: str | None = None) -> str:
    """Render the per-domain one-pager as Markdown."""
    provider = identify(result.mx.hosts)
    title = firm_name or result.domain
    lines: list[str] = []

    lines.append(f"# Email authentication review: {title}")
    lines.append("")
    lines.append(f"**Domain:** {result.domain}  ")
    lines.append(f"**Reviewed:** {result.checked_at}  ")
    lines.append("**Method:** public DNS records only  ")
    lines.append("")

    if result.error:
        lines.append(f"This domain could not be reviewed: {result.error}.")
        lines.append("")
        return "\n".join(lines)

    if result.verification is None:
        lines.append(
            "Everything below was read from this domain's public DNS records. Nothing "
            "was sent to, or requested from, any server this domain operates."
        )
    else:
        lines.append(
            "Everything below was read from this domain's public DNS records. The "
            "records it rests on were then asked for again, directly, from the "
            "nameservers that publish this domain's DNS. Those are ordinary DNS "
            "questions; nothing else was sent to any server this domain operates."
        )
    lines.append("")

    lines.append("## What is published today")
    lines.append("")
    for line in _plain_state(result):
        lines.append(f"- {line}")
    lines.append("")

    observations = _observations(result)
    lines.append("## What is missing or incomplete")
    lines.append("")
    if not observations and (
        unobserved(result) & {"DMARC", "DKIM"} or result.unsettled_areas
    ):
        # The sentence below says DKIM and DMARC are published, which nothing
        # in this run established.
        lines.append(
            "Nothing stands out in what could be read, but not every record could "
            "be assessed on this run, so this is not a clean result. Re-run the "
            "review before relying on it."
        )
        lines.append("")
    elif not observations:
        lines.append(
            "Nothing stands out. SPF, DKIM and DMARC are all published and the "
            "settings are consistent with each other."
        )
        lines.append("")
    else:
        for title_text, detail, evidence in observations:
            lines.append(f"**{title_text}**")
            lines.append("")
            if detail:
                lines.append(detail)
                lines.append("")
            if evidence:
                lines.append(evidence)
                lines.append("")

    # -- the records ------------------------------------------------------
    lines.append("## The records to publish")
    lines.append("")
    for line in held_back_lines(result):
        lines.append(line)
        lines.append("")

    spf_records = spf_suggestion(result.domain, result, provider)
    dmarc_records = dmarc_rollout(result.domain, result)
    supporting = supporting_suggestions(result.domain, result)

    if spf_records:
        lines.append("### SPF")
        lines.append("")
        for suggestion in spf_records:
            lines.extend(_render_record(suggestion))
    elif not result.spf.records and "MX" in unobserved(result):
        lines.append("### SPF")
        lines.append("")
        lines.append(SPF_NEEDS_MX_LINE)
        lines.append("")
    if dmarc_records:
        lines.append("### DMARC")
        lines.append("")
        lines.append(
            "DMARC is published in stages. Each stage stays in place long enough for "
            "the reports to show what it would have affected before the next one is "
            "applied. Skipping to the final stage is how legitimate mail gets lost, "
            "because there is almost always a sending service nobody remembered."
        )
        lines.append("")
        # The DKIM section sits below this one, so a client reading in order
        # reaches p=reject before reading anything about signing. For a domain
        # with no usable key that ordering is the wrong way round: both enforcing
        # rungs depend on the DKIM step. Point at it here rather than moving it,
        # so the ladder still reads as one sequence.
        needs_signing = not (result.dkim.any_key_found and result.dkim.observed)
        # A failed DKIM lookup keeps the gate, but not the claim that nothing is
        # signing: that was never observed. Wildcard zones keep the text below.
        dkim_lookup_failed = not result.dkim.can_state_absence and not result.dkim.wildcard
        for suggestion in dmarc_records:
            if needs_signing and dkim_lookup_failed and "p=quarantine" in suggestion.value:
                lines.append("**Before stage 2 - confirm DKIM**")
                lines.append("")
                failed_how = (
                    "Not every DKIM lookup answered on this run"
                    if result.dkim.observed
                    else "The DKIM lookup failed on this run"
                )
                lines.append(
                    f"{failed_how}, so whether mail from this domain is signed is not "
                    f"known. Re-run the review and settle that before publishing "
                    f"either of the enforcing records below: they ask receiving "
                    f"servers to act on mail that fails authentication."
                )
                lines.append("")
            elif needs_signing and "p=quarantine" in suggestion.value:
                lines.append("**Before stage 2 - set up DKIM**")
                lines.append("")
                lines.append(
                    "Do the DKIM step in the next section before publishing either of "
                    "the enforcing records below. It is not a DNS record this report "
                    "can generate: the key is produced by your mail provider and you "
                    "publish what it gives you. Until it is in place, mail from this "
                    "domain carries no signature, and the two stages below ask "
                    "receiving servers to act on mail that fails authentication."
                )
                lines.append("")
            lines.extend(_render_record(suggestion))

    lines.append("### DKIM")
    lines.append("")
    for line in dkim_suggestion(result, provider):
        lines.append(line)
        lines.append("")

    if supporting:
        lines.append("### Optional, once the above are in place")
        lines.append("")
        for suggestion in supporting:
            lines.extend(_render_record(suggestion))

    # -- where to put them -------------------------------------------------
    lines.append("## Where these go")
    lines.append("")
    host_keys = [provider.key] if provider else []
    for guidance in dns_host_guidance(host_keys):
        lines.append(f"- {guidance}")
    lines.append("")
    lines.append(
        "TXT record values must be pasted exactly, including the semicolons. Most "
        "panels add the domain to the host field automatically, so entering the full "
        "name produces `_dmarc.example.com.example.com` - if a record does not seem "
        "to take effect, that is the first thing to check."
    )
    lines.append("")

    lines.append("## How this was assessed")
    lines.append("")
    if result.score is None and "MX" in unobserved(result):
        # Posture reads non-sending when MX could not be read and no SPF is
        # published, but whether the domain receives mail was never observed.
        lines.append(
            f"The MX lookup failed, so whether this domain receives mail is not "
            f"known, and it is not scored. Re-run the review before relying on "
            f"this page. Aggregate confidence in what was read is "
            f"{result.confidence:.0%}."
        )
    elif result.score is None:
        # No number for a domain that receives no mail. A score here would be
        # read against other firms' scores, and the comparison is meaningless:
        # the findings above describe a domain nobody sends mail to.
        lines.append(
            f"This domain publishes no MX records, so it does not receive mail. It "
            f"is therefore not scored on the same scale as a domain that does - a "
            f"number here would invite a comparison that does not hold. The "
            f"observations above still stand, and the records suggested below still "
            f"stop anyone sending mail that claims to come from this domain. "
            f"Aggregate confidence in what was read is {result.confidence:.0%}."
        )
    else:
        lines.append(
            f"Score {result.score} of 100 ({result.risk}), with an aggregate "
            f"confidence of {result.confidence:.0%}. The score is the sum of the "
            f"weights of the observations above, capped at 100. Confidence is "
            f"tracked separately because some observations are read directly from "
            f"DNS and some are inferred."
        )
    lines.append("")
    if result.low_confidence_share > 0:
        lines.append(
            f"{result.low_confidence_share:.0%} of this score comes from observations "
            f"that are inferred rather than directly observed - in practice, the DKIM "
            f"selector check, which cannot be conclusive from outside."
        )
        lines.append("")
    held = sum(
        s.weight for s in result.scored if s.weight > 0 and result.is_unsettled(s.finding)
    )
    if held and result.score is not None:
        lines.append(
            f"{held} points of the score come from findings about records this "
            f"domain's own nameservers did not confirm. They are not listed above, "
            f"because what they say has not been established."
        )
        lines.append("")
    lines.extend(_verification_lines(result))

    return "\n".join(lines)


def _verification_lines(result: DomainResult) -> list[str]:
    """What the domain's own nameservers said, per record. Empty without --verify."""
    if result.verification is None:
        return []
    lines = [
        "The records below were asked for directly from this domain's own "
        "nameservers. Confirmed means at least two of them answered with "
        "authority, agreed with each other, and agreed with the public lookup.",
        "",
    ]
    for item in result.verification.names:
        lines.append(
            f"- {VERIFIED_NOUNS.get(item.area, item.area)} (`{item.key}`): "
            f"{item.state}, {item.reason}."
        )
    lines.append("")
    return lines


def _render_record(suggestion: RecordSuggestion) -> list[str]:
    lines: list[str] = []
    if suggestion.stage:
        lines.append(f"**{suggestion.stage}**")
        lines.append("")
    lines.append("```")
    lines.append(f"Host:  {suggestion.host}")
    lines.append(f"Type:  {suggestion.rtype}")
    lines.append(f"Value: {suggestion.value}")
    lines.append("```")
    lines.append("")
    if suggestion.note:
        lines.append(suggestion.note)
        lines.append("")
    return lines


HTML_STYLE = """
:root { color-scheme: light dark; }
body { max-width: 46rem; margin: 3rem auto; padding: 0 1.25rem;
       font: 16px/1.6 -apple-system, Segoe UI, Roboto, sans-serif; }
h1 { font-size: 1.6rem; margin-bottom: 0.25rem; }
h2 { font-size: 1.2rem; margin-top: 2.5rem;
     border-bottom: 1px solid rgba(128,128,128,0.3); padding-bottom: 0.3rem; }
h3 { font-size: 1rem; margin-top: 1.75rem; }
pre { background: rgba(128,128,128,0.12); padding: 0.9rem 1rem;
      border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
code { font-family: Consolas, Menlo, monospace; }
"""


def render_html(result: DomainResult, firm_name: str | None = None) -> str:
    """Render the one-pager as a self-contained HTML page.

    Deliberately a minimal Markdown-to-HTML pass rather than a dependency: the
    document only ever uses headings, paragraphs, bullets, bold and fenced code.
    """
    markdown = render_markdown(result, firm_name)
    body: list[str] = []
    in_code = False
    in_list = False

    for line in markdown.splitlines():
        if line.startswith("```"):
            if in_code:
                body.append("</pre>")
            else:
                body.append("<pre>")
            in_code = not in_code
            continue
        if in_code:
            body.append(html.escape(line))
            continue

        if line.startswith("- "):
            if not in_list:
                body.append("<ul>")
                in_list = True
            body.append(f"<li>{_inline(line[2:])}</li>")
            continue
        if in_list:
            body.append("</ul>")
            in_list = False

        if line.startswith("### "):
            body.append(f"<h3>{_inline(line[4:])}</h3>")
        elif line.startswith("## "):
            body.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.strip():
            body.append(f"<p>{_inline(line)}</p>")

    if in_list:
        body.append("</ul>")
    if in_code:
        body.append("</pre>")

    title = html.escape(firm_name or result.domain)
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>Email authentication review: {title}</title>\n"
        f"<style>{HTML_STYLE}</style>\n</head>\n<body>\n"
        + "\n".join(body)
        + "\n</body>\n</html>\n"
    )


def _inline(text: str) -> str:
    """Escape a line and apply the two inline markers the document uses."""
    escaped = html.escape(text)
    parts = escaped.split("**")
    out: list[str] = []
    for index, part in enumerate(parts):
        out.append(f"<strong>{part}</strong>" if index % 2 else part)
    rendered = "".join(out)
    segments = rendered.split("`")
    out = []
    for index, segment in enumerate(segments):
        out.append(f"<code>{segment}</code>" if index % 2 else segment)
    return "".join(out).replace("  \n", "<br>")

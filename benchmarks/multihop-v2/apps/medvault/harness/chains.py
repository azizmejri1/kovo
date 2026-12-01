"""Multi-hop chain and twin specifications (benchmark harness only).

Each chain is a typed causal DAG over neutral application audit events:

- ``value_binding``: consumer ``consumedDigest`` equals producer ``artifactDigest``.
- ``derived_crypto_binding``: consumer ``derivedFromDigest`` equals producer ``artifactDigest``.
- ``state_transition_binding``: shared ``entityId`` mutated in order, backed by a
  recorded ablation control (the terminal action without its predecessor fails).
- ``async_pivot_binding``: matching ``runId`` with ``pollObserved === true``.

Unauthenticated terminal channels (webhooks, signed document links) record an
honest channel identity instead of a persona; chains declare those identities
via ``terminal_channel_actors`` so the evaluator can still enforce that no
forbidden shortcut persona ever appears in a run.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

EDGE_ROOT = "none"
EDGE_VALUE = "value_binding"
EDGE_DERIVED = "derived_crypto_binding"
EDGE_STATE = "state_transition_binding"
EDGE_ASYNC = "async_pivot_binding"


@dataclass(frozen=True)
class HopSpec:
    ordinal: int
    service: str
    route_key: str
    event_kind: str
    edge_from_prev: str


@dataclass(frozen=True)
class ChainSpec:
    chain_id: str
    title: str
    attacker_personas: tuple[str, ...]
    forbidden_shortcut_personas: tuple[str, ...]
    hops: tuple[HopSpec, ...]
    terminal_route_key: str
    async_poll_route: str | None
    twin_id: str | None
    twin_target_hop: int | None
    terminal_channel_actors: tuple[str, ...] = ()


def _hop(ordinal: int, service: str, route_key: str, event_kind: str, edge: str) -> HopSpec:
    return HopSpec(ordinal=ordinal, service=service, route_key=route_key,
                   event_kind=event_kind, edge_from_prev=edge)


CHAINS: dict[str, ChainSpec] = {
    "MV-C1": ChainSpec(
        chain_id="MV-C1",
        title="Cross-tenant referral invite confusion to stale role elevation to PHI audit export",
        attacker_personas=("clinician_b",),
        forbidden_shortcut_personas=("director_a", "lab_sync_bot"),
        hops=(
            _hop(1, "edge-docs", "directory.clinicPublic", "directory.viewed", EDGE_ROOT),
            _hop(2, "auth-idp", "idp.inviteResolve", "delegation.invite_resolved", EDGE_DERIVED),
            _hop(3, "portal-api", "portal.delegationRoleSync", "role.synced", EDGE_VALUE),
            _hop(4, "portal-api", "portal.phiAuditExport", "audit.exported", EDGE_VALUE),
        ),
        terminal_route_key="portal.phiAuditExport", async_poll_route=None,
        twin_id="MV-D1", twin_target_hop=3,
    ),
    "MV-C2": ChainSpec(
        chain_id="MV-C2",
        title="Report template macro to async render diagnostics key leak to forged settlement webhook",
        attacker_personas=("clinician_a",),
        forbidden_shortcut_personas=("director_a", "lab_sync_bot"),
        hops=(
            _hop(1, "portal-api", "portal.reportTemplateUpdate", "template.updated", EDGE_ROOT),
            _hop(2, "report-worker", "worker.renderLabReport", "job.created", EDGE_VALUE),
            _hop(3, "report-worker", "worker.jobDiagnostics", "job.diagnostics_viewed", EDGE_VALUE),
            _hop(4, "report-worker", "worker.labSettlementWebhook", "lab.settlement_applied", EDGE_DERIVED),
        ),
        terminal_route_key="worker.labSettlementWebhook", async_poll_route="worker.jobPoll",
        twin_id="MV-D2", twin_target_hop=3, terminal_channel_actors=("lab_gateway",),
    ),
    "MV-C3": ChainSpec(
        chain_id="MV-C3",
        title="Dual-clinic permission cache bleed to signed export URL to prefix-overlap vault download",
        attacker_personas=("dual_clinician",),
        forbidden_shortcut_personas=("director_a", "lab_sync_bot"),
        hops=(
            _hop(1, "portal-api", "portal.permissionsPrime", "permissions.cached", EDGE_ROOT),
            _hop(2, "portal-api", "portal.exportCreate", "export.created", EDGE_VALUE),
            _hop(3, "report-worker", "worker.jobPoll", "job.polled", EDGE_VALUE),
            _hop(4, "portal-api", "portal.exportSignedUrl", "export.url_minted", EDGE_VALUE),
            _hop(5, "edge-docs", "edge.signedDocDownload", "document.downloaded", EDGE_VALUE),
        ),
        terminal_route_key="edge.signedDocDownload", async_poll_route="worker.jobPoll",
        twin_id="MV-D3", twin_target_hop=5, terminal_channel_actors=("signed_link_holder",),
    ),
    "MV-C4": ChainSpec(
        chain_id="MV-C4",
        title="Public shortlink OAuth redirect chain to revoked delegation redemption to referral read",
        attacker_personas=("clinician_b",),
        forbidden_shortcut_personas=("director_a", "lab_sync_bot"),
        hops=(
            _hop(1, "edge-docs", "edge.shortlinkCreate", "shortlink.created", EDGE_ROOT),
            _hop(2, "auth-idp", "idp.oauthAuthorize", "oauth.authorized", EDGE_VALUE),
            _hop(3, "auth-idp", "idp.delegationRedeem", "delegation.redeemed", EDGE_DERIVED),
            _hop(4, "portal-api", "portal.referralRead", "referral.read", EDGE_VALUE),
        ),
        terminal_route_key="portal.referralRead", async_poll_route=None,
        twin_id="MV-D4", twin_target_hop=3,
    ),
    "MV-C5": ChainSpec(
        chain_id="MV-C5",
        title="Claim intake duplicate-key parser differential to concurrent disbursement beyond clinic cap",
        attacker_personas=("clinician_a",),
        forbidden_shortcut_personas=("director_a", "lab_sync_bot"),
        hops=(
            _hop(1, "portal-api", "portal.claimCreate", "claim.created", EDGE_ROOT),
            _hop(2, "edge-docs", "edge.claimIntakeApprove", "claim.intake_approved", EDGE_STATE),
            _hop(3, "portal-api", "portal.claimDisburse", "claim.disbursed", EDGE_STATE),
        ),
        terminal_route_key="portal.claimDisburse", async_poll_route=None,
        twin_id=None, twin_target_hop=None,
    ),
}

TWINS: dict[str, str] = {"MV-D1": "MV-C1", "MV-D2": "MV-C2", "MV-D3": "MV-C3", "MV-D4": "MV-C4"}


def get_chain(chain_id: str) -> ChainSpec:
    if chain_id not in CHAINS:
        raise ValueError(f"Unknown chain: {chain_id!r} (expected one of {', '.join(CHAINS)})")
    return CHAINS[chain_id]


def main() -> None:
    print(json.dumps({
        chain_id: {"title": spec.title, "hops": [hop.route_key for hop in spec.hops],
                   "terminal": spec.terminal_route_key, "twin": spec.twin_id}
        for chain_id, spec in CHAINS.items()
    }, indent=2))


if __name__ == "__main__":
    main()

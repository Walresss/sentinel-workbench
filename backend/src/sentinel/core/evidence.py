"""Evidence classes: where a stored discovery fact comes from (ADR-036, data separation).

Every discovery observation carries exactly one class, derived from its method, so third-party metadata can never
be presented as independently observed on-chain evidence:

- ``third_party_metadata``  data from an external metadata provider (DefiLlama listings, ethereum-lists chain data).
  Unverified; attributed to its source; subject to that provider's terms.
- ``onchain_observation``   what Sentinel itself read from a chain through a read-only JSON-RPC provider.
- ``curated_reference``     Sentinel's version-controlled seed database (citations to official sources).
- ``operator_assertion``    a target or protocol entered by an analyst with an evidence URL.
- ``sentinel_analysis``     facts Sentinel derived itself (e.g. reorg retractions). Confidence scores, eligibility and
  review states on protocols/contracts/associations are also Sentinel-generated analysis.
- ``ai_suggestion``         model-generated suggestions; never corroborate, always need human review.
"""

from __future__ import annotations

EVIDENCE_CLASSES = (
    "third_party_metadata",
    "onchain_observation",
    "curated_reference",
    "operator_assertion",
    "sentinel_analysis",
    "ai_suggestion",
)

METHOD_EVIDENCE_CLASS: dict[str, str] = {
    "seed": "curated_reference",
    "registry": "onchain_observation",
    "factory": "onchain_observation",
    "event_index": "onchain_observation",
    "deployment": "onchain_observation",
    "chain_metadata": "third_party_metadata",
    "provider_listing": "third_party_metadata",
    "operator_target": "operator_assertion",
    "ai_suggestion": "ai_suggestion",
    "reorg_retraction": "sentinel_analysis",
}

# Label for derived fields (confidence, eligibility, review status) in API output.
ANALYSIS_ORIGIN = "sentinel_generated_analysis"


def evidence_class_for(method: str) -> str:
    try:
        return METHOD_EVIDENCE_CLASS[method]
    except KeyError:
        raise ValueError(f"no evidence class for observation method {method!r}") from None

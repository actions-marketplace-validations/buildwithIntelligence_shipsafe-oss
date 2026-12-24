"""Canonical ShipSafe technical-evidence disclaimers.

Keep the short line on concise machine outputs and agent contracts, and the full
clause on paid deliverables, legal files, and public-facing storefront copy.
"""

from __future__ import annotations

SHORT_DISCLAIMER = (
    "Automated technical findings for engineering review — not a legal opinion."
)

FULL_DISCLAIMER = (
    "Automated technical findings for engineering review — not a legal opinion or "
    "legal advice. This output is generated from automated static analysis of manifests, "
    "lockfiles, and license metadata. Static analysis can have false positives and false "
    "negatives and may not identify every license obligation, vulnerability, or restriction. "
    "The output is provided \"AS IS\" without warranty or indemnification of any kind. "
    "Qualified IP counsel is required to review and provide legal sign-off before relying "
    "on the output for commercial release, enterprise procurement, or M&A decisions."
)

LEGAL_EVIDENCE_DISCLAIMER = FULL_DISCLAIMER

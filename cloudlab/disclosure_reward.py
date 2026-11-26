"""Replayable coordinated disclosure, rights, payment and publication protocol.

The module deliberately separates identities that a report fingerprint would
otherwise collapse:

* exploit chains and reproduction evidence;
* submission envelopes and trustworthy priority evidence;
* per-researcher contributions and authorizations;
* scheme/rights agreements;
* reward allocations, bank attempts and tax receipts;
* customer notices/deliveries;
* fixes, rollbacks and publications.

All mutations go through :func:`run`, which is audited by
:func:`cloudlab.store.audit_run`.  Consequently a SQLite file can be rebuilt by
:func:`cloudlab.store.replay`.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional

from .store import audit_run, record, transaction, replay as replay_store
from .security_report import submit as submit_legacy_report
from .reward import provisional_offer as legacy_provisional_offer
from . import registry as _registry
from . import route as _route
from . import drain as _drain


SUBSYSTEM = "disclosure_reward"

# Scheme aliases make the two formal choices explicit without forcing one
# vocabulary on callers.
SCHEME_ALIASES = {
    "a": "buyout_exclusive",
    "plan_a": "buyout_exclusive",
    "buyout": "buyout_exclusive",
    "buyout_exclusive": "buyout_exclusive",
    "exclusive": "buyout_exclusive",
    "exclusive_buyout": "buyout_exclusive",
    "b": "limited_internal",
    "plan_b": "limited_internal",
    "limited": "limited_internal",
    "limited_internal": "limited_internal",
    "internal_license": "limited_internal",
}

SCHEME_FACTOR_BPS = {
    # The buyout purchases the complete chain and exclusive disclosure right.
    "buyout_exclusive": 20_000,
    # The limited internal licence is intentionally the lower reward.
    "limited_internal": 10_000,
}

SCHEME_RIGHTS = {
    "buyout_exclusive": {
        "exclusive_disclosure": True,
        "researcher_can_publish": False,
        "platform_right": "exclusive_full_chain",
    },
    "limited_internal": {
        "exclusive_disclosure": False,
        "researcher_can_publish": True,
        "platform_right": "limited_internal_use",
    },
}

TIER_BPS = {
    "none": 10_000,
    "standard": 10_000,
    "contract_standard": 10_000,
    "silver": 11_000,
    "gold": 12_500,
    "enterprise": 12_500,
    "platinum": 15_000,
    "premium": 15_000,
}

SCOPE_BPS = {
    "full": 10_000,
    "full_chain": 10_000,
    "complete_chain": 10_000,
    "end_to_end": 10_000,
    "partial": 6_000,
    "partial_chain": 6_000,
    "poc": 4_000,
    "proof_of_concept": 4_000,
}

SENSITIVE_KEYS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "token", "access_token", "refresh_token", "id_token", "api_key",
    "apikey", "x-api-key", "secret", "client_secret", "password",
    "passwd", "session", "sessionid", "session_id", "credentials",
}

_REDACTED = "[REDACTED]"
_TOKEN_PATTERNS = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("live_token", re.compile(r"\b(?:tok|sk|rk|pk)_(?:live|test)_[A-Za-z0-9._-]{6,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")),
    ("credential_kv", re.compile(
        r"(?i)((?:authorization|api[_\-]?key|access[_\-]?token|refresh[_\-]?token|"
        r"token|secret|password|passwd|session(?:id)?|cookie)"
        r"(?:[\"']?\s*[:=]\s*[\"']?))([^\s\"'&;,]+)"
    )),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

_HTTP_TRAFFIC = re.compile(r"(?im)^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d")


SCHEMA = """
CREATE TABLE IF NOT EXISTS dr_chains(
    chain_id TEXT PRIMARY KEY,
    canonical_key TEXT NOT NULL,
    vulnerability_class TEXT,
    severity INTEGER NOT NULL,
    status TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_reports(
    report_id TEXT PRIMARY KEY,
    legacy_report_id TEXT,
    chain_id TEXT,
    researcher TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    encoding_variant TEXT,
    channel TEXT,
    claimed_minute INTEGER,
    server_minute INTEGER,
    effective_minute INTEGER,
    timeline_status TEXT NOT NULL,
    discovery_status TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    envelope TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_time_evidence(
    evidence_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    minute INTEGER,
    authentic INTEGER NOT NULL,
    trusted INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_attachments(
    attachment_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    categories TEXT NOT NULL,
    safe_content TEXT,
    raw_present INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_reproductions(
    reproduction_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    report_id TEXT,
    attempt INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    isolated_environment TEXT,
    policy_id TEXT,
    policy_generation INTEGER,
    policy_snapshot TEXT,
    affected_versions TEXT NOT NULL,
    scope_bps INTEGER NOT NULL,
    request_sequence TEXT NOT NULL,
    observed_result TEXT NOT NULL,
    cleanup_proof TEXT NOT NULL,
    tested_at INTEGER NOT NULL,
    failure_reason TEXT
);
CREATE TABLE IF NOT EXISTS dr_evidence(
    evidence_id TEXT PRIMARY KEY,
    chain_id TEXT,
    report_id TEXT,
    researcher TEXT,
    kind TEXT NOT NULL,
    authentic INTEGER NOT NULL,
    minute INTEGER,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_contributions(
    contribution_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    points INTEGER NOT NULL,
    kinds TEXT NOT NULL,
    evidence_ids TEXT NOT NULL,
    detail TEXT NOT NULL,
    UNIQUE(chain_id, researcher)
);
CREATE TABLE IF NOT EXISTS dr_authorizations(
    authorization_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    scope TEXT NOT NULL,
    status TEXT NOT NULL,
    signed_at INTEGER,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_auth_events(
    event_id TEXT PRIMARY KEY,
    authorization_id TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_agreement_signatures(
    signature_id TEXT PRIMARY KEY,
    agreement_id TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    signed_at INTEGER NOT NULL,
    detail TEXT NOT NULL,
    UNIQUE(agreement_id, researcher)
);
CREATE TABLE IF NOT EXISTS dr_agreements(
    agreement_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    scheme TEXT NOT NULL,
    status TEXT NOT NULL,
    selected_by TEXT,
    selected_at INTEGER,
    offer_id TEXT,
    base_amount INTEGER NOT NULL,
    gross_amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    calculation TEXT NOT NULL,
    terms TEXT NOT NULL,
    rights_state TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS dr_one_effective_agreement
    ON dr_agreements(chain_id)
    WHERE status IN ('effective','completed');
CREATE TABLE IF NOT EXISTS dr_allocations(
    allocation_id TEXT PRIMARY KEY,
    agreement_id TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    contribution_id TEXT NOT NULL,
    points INTEGER NOT NULL,
    share_bps INTEGER NOT NULL,
    gross_amount INTEGER NOT NULL,
    withholding_bps INTEGER NOT NULL,
    withholding_amount INTEGER NOT NULL,
    net_amount INTEGER NOT NULL,
    status TEXT NOT NULL,
    rights_vested INTEGER NOT NULL,
    tax_receipt_id TEXT,
    current_payment_id TEXT,
    detail TEXT NOT NULL,
    UNIQUE(agreement_id, researcher)
);
CREATE TABLE IF NOT EXISTS dr_ledger(
    ledger_id TEXT PRIMARY KEY,
    agreement_id TEXT,
    allocation_id TEXT,
    chain_id TEXT,
    kind TEXT NOT NULL,
    amount INTEGER NOT NULL,
    at INTEGER NOT NULL,
    reference TEXT,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_payments(
    payment_id TEXT PRIMARY KEY,
    allocation_id TEXT NOT NULL,
    agreement_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    amount INTEGER NOT NULL,
    status TEXT NOT NULL,
    bank_reference TEXT,
    parent_payment_id TEXT,
    sent_at INTEGER,
    settled_at INTEGER,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_tax_receipts(
    receipt_id TEXT PRIMARY KEY,
    allocation_id TEXT NOT NULL,
    agreement_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    at INTEGER NOT NULL,
    reference TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_fixes(
    fix_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    policy_id TEXT,
    fixed_generation INTEGER,
    affected_versions TEXT NOT NULL,
    status TEXT NOT NULL,
    deployed_at INTEGER,
    verified_at INTEGER,
    verification_reproduction_id TEXT,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_fix_events(
    event_id TEXT PRIMARY KEY,
    fix_id TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_notices(
    notice_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    affected_versions TEXT NOT NULL,
    mitigation_steps TEXT NOT NULL,
    body_safe TEXT NOT NULL,
    contains_exploit_details INTEGER NOT NULL,
    actionable_mitigation INTEGER NOT NULL,
    replaces_notice_id TEXT,
    issued_at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_notice_deliveries(
    delivery_id TEXT PRIMARY KEY,
    notice_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    channel TEXT NOT NULL,
    delivered_at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_voice_records(
    voice_id TEXT PRIMARY KEY,
    publication_id TEXT NOT NULL,
    researcher TEXT NOT NULL,
    kind TEXT NOT NULL,
    statement TEXT,
    approved INTEGER NOT NULL,
    at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_publications(
    publication_id TEXT PRIMARY KEY,
    chain_id TEXT NOT NULL,
    agreement_id TEXT,
    kind TEXT NOT NULL,
    license TEXT NOT NULL,
    title TEXT,
    body_safe TEXT NOT NULL,
    attribution TEXT NOT NULL,
    voice_state TEXT NOT NULL,
    original_due INTEGER NOT NULL,
    current_due INTEGER NOT NULL,
    published_at INTEGER,
    status TEXT NOT NULL,
    requires_customer_advisory INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_pub_events(
    event_id TEXT PRIMARY KEY,
    publication_id TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    old_due INTEGER,
    new_due INTEGER,
    reason TEXT,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dr_receipts(
    receipt_id TEXT PRIMARY KEY,
    report_id TEXT,
    chain_id TEXT,
    researcher TEXT,
    safe_payload TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""


# ---------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------

def _j(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _load(text: Any, default: Any = None) -> Any:
    if text is None or text == "":
        return default
    if isinstance(text, (dict, list)):
        return text
    return json.loads(text)


def _dict(row: Optional[sqlite3_Row]) -> Optional[Dict[str, Any]]:  # noqa: F821
    return dict(row) if row is not None else None


def ensure_schema(db) -> None:
    # executescript() implicitly commits, so inside audit_run's transaction we
    # execute the semicolon-separated DDL statements individually.
    if db.in_transaction:
        for statement in SCHEMA.split(";"):
            if statement.strip():
                db.execute(statement)
    else:
        db.executescript(SCHEMA)


def _first(payload: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in payload and payload[name] is not None:
            return payload[name]
    return default


def _blocked(reason: str, **extra: Any) -> Dict[str, Any]:
    result = {"decision": "blocked", "reason": reason}
    result.update(extra)
    return result


def _ok(decision: str, **extra: Any) -> Dict[str, Any]:
    result = {"decision": decision}
    result.update(extra)
    return result


def _same(existing: Mapping[str, Any], expected: Mapping[str, Any], fields: Iterable[str]) -> bool:
    return all(existing.get(field) == expected.get(field) for field in fields)


def _domain_event(db, object_id: str, event: str, version: int = 1, detail: Optional[dict] = None) -> None:
    record(db, SUBSYSTEM, object_id, event, int(version), detail or {})


def canonical_chain_key(*parts: Any) -> str:
    """Build a canonical chain key from stable facts, not a report fingerprint."""
    stable = []
    for part in parts:
        if part is None:
            continue
        text = str(part).strip().lower()
        text = re.sub(r"[\s/\\:._-]+", ":", text)
        text = re.sub(r":+", ":", text).strip(":")
        if text:
            stable.append(text)
    return "chain:" + ":".join(stable)


def detect_sensitive(value: Any) -> set:
    categories: set = set()

    def walk(item: Any, key: Optional[str] = None) -> None:
        if key and str(key).lower() in SENSITIVE_KEYS and item not in (None, "", []):
            categories.add("credential")
        if isinstance(item, Mapping):
            for k, v in item.items():
                walk(v, str(k))
        elif isinstance(item, (list, tuple)):
            for v in item:
                walk(v, key)
        elif isinstance(item, str):
            if _HTTP_TRAFFIC.search(item):
                categories.add("customer_traffic")
            for category, pattern in _TOKEN_PATTERNS:
                if pattern.search(item):
                    categories.add("credential" if category != "email" else "customer_contact")

    walk(value)
    return categories


def redact_sensitive(value: Any) -> Any:
    """Return a copy safe for a researcher receipt or public document."""
    if isinstance(value, Mapping):
        result = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS and item not in (None, "", []):
                result[key] = _REDACTED + ":credential"
            else:
                result[key] = redact_sensitive(item)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        result = value
        if _HTTP_TRAFFIC.search(result):
            return _REDACTED + ":customer_traffic"
        for category, pattern in _TOKEN_PATTERNS:
            replacement = _REDACTED + (":contact" if category == "email" else ":credential")
            if category == "bearer":
                result = pattern.sub(r"\1" + replacement, result)
            elif category == "credential_kv":
                result = pattern.sub(r"\1" + replacement, result)
            else:
                result = pattern.sub(replacement, result)
        return result
    return value


def assert_external_safe(value: Any, *, allow_exploit_details: bool = False) -> Optional[List[str]]:
    categories = detect_sensitive(value)
    if categories:
        return sorted(categories)
    if not allow_exploit_details and isinstance(value, Mapping) and value.get("contains_exploit_details") is True:
        return ["exploit_details"]
    return None


def _hash_content(content: Any) -> str:
    raw = _j(content) if not isinstance(content, (str, bytes)) else content
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _bps_factor(value: Any, aliases: Mapping[str, int], default: Optional[int] = None) -> int:
    if value is None:
        if default is None:
            raise ValueError("missing factor")
        return default
    if isinstance(value, bool):
        raise ValueError("boolean is not a factor")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return max(0, round(value * 10_000))
    text = str(value).strip().lower()
    if text in aliases:
        return aliases[text]
    if text.endswith("bps"):
        return int(text[:-3])
    if text.endswith("%"):
        return round(float(text[:-1]) * 100)
    return int(text)


def normalize_scheme(value: str) -> str:
    key = str(value or "").strip().lower()
    if key not in SCHEME_ALIASES:
        raise ValueError(f"unknown_scheme:{value}")
    return SCHEME_ALIASES[key]


def calculate_reward(
    base_amount: Optional[int] = None,
    *,
    amount: Optional[int] = None,
    offer_id: Optional[str] = None,
    db=None,
    severity: Optional[int] = None,
    unit: Optional[int] = None,
    scope: Any = "full_chain",
    scope_bps: Optional[int] = None,
    reproduced_scope_bps: Optional[int] = None,
    prior_public_overlap_bps: Optional[int] = None,
    public_overlap_bps: Optional[int] = None,
    existing_public_bps: Optional[int] = None,
    prior_public_materials: Optional[Iterable[Mapping[str, Any]]] = None,
    contract_tier: Optional[str] = "standard",
    tier: Optional[str] = None,
    tier_bps: Optional[int] = None,
    contract_multiplier: Optional[float] = None,
    scheme: str = "limited_internal",
) -> Dict[str, Any]:
    """Calculate the actual chain-level reward pool.

    ``base_amount`` is the severity/unit starting point.  Reproduction scope,
    already-public overlap, contract tier and the purchased scheme all adjust
    it.  The provisional offer is never treated as paid.
    """
    source = "base_amount"
    if base_amount is None and amount is not None:
        base_amount = amount
        source = "amount"
    if base_amount is None and offer_id is not None and db is not None:
        row = db.execute("SELECT amount FROM reward_offers WHERE id=?", (offer_id,)).fetchone()
        if not row:
            return {"decision": "unavailable", "reason": "unknown_offer", "offer_id": offer_id}
        base_amount = row["amount"]
        source = "provisional_offer"
    if base_amount is None and severity is not None and unit is not None:
        base_amount = int(severity) * int(unit)
        source = "severity_unit"
    if base_amount is None or int(base_amount) < 0:
        return {"decision": "unavailable", "reason": "missing_reward_base"}

    base_amount = int(base_amount)
    if scope_bps is None:
        scope_bps = reproduced_scope_bps
    if scope_bps is None:
        scope_bps = _bps_factor(scope, SCOPE_BPS, 10_000)
    scope_bps = max(0, min(10_000, int(scope_bps)))

    overlap = prior_public_overlap_bps
    if overlap is None:
        overlap = public_overlap_bps
    if overlap is None:
        overlap = existing_public_bps
    materials = list(prior_public_materials or [])
    material_overlaps = [int(m.get("overlap_bps", 0)) for m in materials if isinstance(m, Mapping)]
    if material_overlaps:
        material_overlap = max(0, min(10_000, max(material_overlaps)))
        overlap = material_overlap if overlap is None else max(int(overlap), material_overlap)
    overlap_bps = max(0, min(10_000, int(overlap or 0)))
    novelty_bps = 10_000 - overlap_bps

    if tier_bps is None and contract_multiplier is not None:
        tier_bps = max(0, round(float(contract_multiplier) * 10_000))
    if tier_bps is None:
        tier_bps = TIER_BPS.get(str(tier or contract_tier or "standard").lower(), 10_000)
    tier_bps = max(0, int(tier_bps))

    scheme_name = normalize_scheme(scheme)
    scheme_bps = SCHEME_FACTOR_BPS[scheme_name]

    amount_value = base_amount
    amount_value = amount_value * scope_bps // 10_000
    amount_value = amount_value * novelty_bps // 10_000
    amount_value = amount_value * tier_bps // 10_000
    amount_value = amount_value * scheme_bps // 10_000

    return {
        "decision": "calculated",
        "source": source,
        "offer_id": offer_id,
        "base_amount": base_amount,
        "scope_bps": scope_bps,
        "public_overlap_bps": overlap_bps,
        "novelty_bps": novelty_bps,
        "contract_tier": tier or contract_tier or "standard",
        "tier_bps": tier_bps,
        "scheme": scheme_name,
        "scheme_bps": scheme_bps,
        "amount": int(amount_value),
        "currency": "CNY",
    }


def allocate_by_points(total_amount: int, contributions: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Split an integer pool exactly, preserving the largest remainder."""
    items = list(contributions)
    total_points = sum(int(c["points"]) for c in items)
    if total_points <= 0:
        raise ValueError("positive contribution points required")
    raw = []
    allocated = 0
    for c in items:
        numerator = int(c["points"]) * int(total_amount)
        share_bps = numerator * 10_000 // (int(total_amount) * total_points) if total_amount else 0
        amount = numerator // total_points
        remainder = numerator % total_points
        raw.append({
            "contribution": c,
            "amount": amount,
            "share_bps": share_bps,
            "remainder": remainder,
        })
        allocated += amount
    leftover = int(total_amount) - allocated
    for item in sorted(raw, key=lambda x: (-x["remainder"], str(x["contribution"].get("researcher"))))[:leftover]:
        item["amount"] += 1
    return [{
        "contribution_id": item["contribution"]["contribution_id"],
        "researcher": item["contribution"]["researcher"],
        "points": int(item["contribution"]["points"]),
        "share_bps": item["share_bps"],
        "amount": int(item["amount"]),
    } for item in raw]


# ---------------------------------------------------------------------------
# Core state transitions
# ---------------------------------------------------------------------------

def _open_chain(db, p: Mapping[str, Any]):
    chain_id = _first(p, "chain_id", "id")
    if not chain_id:
        return _blocked("chain_id_required")
    existing = _dict(db.execute("SELECT * FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone())
    canonical_key = p.get("canonical_key") or canonical_chain_key(
        p.get("vulnerability_class"), p.get("canonical_path"), p.get("exploit_path"),
        p.get("root_cause"), p.get("effect"),
    )
    severity = int(p.get("severity", 0))
    expected = {
        "canonical_key": canonical_key,
        "vulnerability_class": p.get("vulnerability_class"),
        "severity": severity,
    }
    if existing:
        if not _same(existing, expected, expected):
            return _blocked("chain_conflict", existing=existing)
        return _ok("reused", chain_id=chain_id, status=existing["status"])
    if severity < 0:
        return _blocked("invalid_severity")
    at = int(_first(p, "opened_at", "at", default=0))
    db.execute(
        "INSERT INTO dr_chains VALUES(?,?,?,?,?,?,?)",
        (chain_id, canonical_key, p.get("vulnerability_class"), severity,
         p.get("status", "open"), at, _j(p.get("detail", {}))),
    )
    _domain_event(db, chain_id, "chain_opened", 1, {"canonical_key": canonical_key})
    return _ok("opened", chain_id=chain_id, canonical_key=canonical_key)


def _add_evidence(db, p: Mapping[str, Any]):
    evidence_id = _first(p, "evidence_id", "id")
    if not evidence_id:
        return _blocked("evidence_id_required")
    existing = db.execute("SELECT * FROM dr_evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
    if existing:
        return _ok("reused", evidence_id=evidence_id)
    authentic = bool(_first(p, "authentic", "verified", default=True))
    db.execute(
        "INSERT INTO dr_evidence VALUES(?,?,?,?,?,?,?,?)",
        (evidence_id, p.get("chain_id"), p.get("report_id"), p.get("researcher"),
         p.get("kind", "general"), 1 if authentic else 0,
         p.get("minute", p.get("at")), _j(p.get("detail", p.get("proof", {})))),
    )
    _domain_event(db, evidence_id, "evidence_added", 1, {
        "chain_id": p.get("chain_id"), "kind": p.get("kind"), "authentic": authentic,
    })
    return _ok("recorded", evidence_id=evidence_id, authentic=authentic)


def _store_attachment(db, report_id: str, attachment_id: str, content: Any,
                      at: int, contains_customer_traffic: bool = False):
    categories = detect_sensitive(content)
    if contains_customer_traffic:
        categories.add("customer_traffic")
    digest = _hash_content(content)
    if categories:
        safe_content = {
            "quarantined": True,
            "sha256": digest,
            "categories": sorted(categories),
            "note": "raw attachment is not distributable; use a sanitized replacement",
        }
        status = "quarantined"
    else:
        safe_content = redact_sensitive(content)
        status = "clean"
    db.execute(
        "INSERT INTO dr_attachments VALUES(?,?,?,?,?,?,?,?)",
        (attachment_id, report_id, digest, status, _j(sorted(categories)),
         _j(safe_content), 1, at),
    )
    return {
        "attachment_id": attachment_id,
        "status": status,
        "categories": sorted(categories),
        "sha256": digest,
        "safe_content": safe_content,
    }


def _add_attachment(db, p: Mapping[str, Any]):
    attachment_id = _first(p, "attachment_id", "id")
    report_id = p.get("report_id")
    if not attachment_id or not report_id:
        return _blocked("attachment_and_report_id_required")
    if db.execute("SELECT 1 FROM dr_attachments WHERE attachment_id=?", (attachment_id,)).fetchone():
        return _ok("reused", attachment_id=attachment_id)
    if not db.execute("SELECT 1 FROM dr_reports WHERE report_id=?", (report_id,)).fetchone():
        return _blocked("unknown_report")
    result = _store_attachment(
        db, report_id, attachment_id, p.get("content", ""), int(p.get("at", 0)),
        bool(p.get("contains_customer_traffic", False)),
    )
    _domain_event(db, attachment_id, "attachment_" + result["status"], 1, {
        "report_id": report_id, "categories": result["categories"],
    })
    return _ok(result["status"], **result)


def _sanitize_attachment(db, p: Mapping[str, Any]):
    attachment_id = _first(p, "attachment_id", "id")
    row = db.execute("SELECT * FROM dr_attachments WHERE attachment_id=?", (attachment_id,)).fetchone()
    if not row:
        return _blocked("unknown_attachment")
    safe = p.get("safe_content", p.get("sanitized_content"))
    if safe is None:
        return _blocked("sanitized_content_required")
    categories = detect_sensitive(safe)
    if categories:
        return _blocked("sanitized_content_still_sensitive", categories=sorted(categories))
    db.execute(
        "UPDATE dr_attachments SET status='sanitized', safe_content=? WHERE attachment_id=?",
        (_j(safe), attachment_id),
    )
    _domain_event(db, attachment_id, "attachment_sanitized", 1, {"by": p.get("sanitized_by")})
    return _ok("sanitized", attachment_id=attachment_id, safe_content=safe)


def _intake_report(db, p: Mapping[str, Any]):
    report_id = _first(p, "report_id", "id")
    researcher = p.get("researcher")
    fingerprint = p.get("fingerprint")
    severity = int(p.get("severity", 0))
    if not report_id or not researcher or not fingerprint or severity < 0:
        return _blocked("invalid_report")

    existing = _dict(db.execute("SELECT * FROM dr_reports WHERE report_id=?", (report_id,)).fetchone())
    if existing:
        same = (
            existing["researcher"] == researcher
            and existing["fingerprint"] == fingerprint
            and int(_load(existing["envelope"], {}).get("severity", severity)) == severity
        )
        if not same:
            return _blocked("report_conflict")
        return _ok("reused", report_id=report_id, effective_minute=existing["effective_minute"])

    # Preserve compatibility with the isolated report ledger and provisional
    # severity-based offer.  This runs in a savepoint under run()'s transaction.
    legacy_id = p.get("legacy_report_id") or report_id
    legacy = submit_legacy_report(db, legacy_id, researcher, fingerprint, severity)
    if legacy.get("decision") in {"invalid"}:
        return _blocked("invalid_legacy_report", legacy=legacy)
    if legacy.get("decision") == "conflict":
        return _blocked("legacy_report_conflict", legacy=legacy)

    chain_id = p.get("chain_id")
    if chain_id and not db.execute("SELECT 1 FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone():
        opened = _open_chain(db, {
            "chain_id": chain_id,
            "canonical_key": p.get("canonical_key"),
            "vulnerability_class": p.get("vulnerability_class"),
            "severity": severity,
            "at": p.get("at", p.get("server_received_minute", 0)),
        })
        if opened.get("decision") == "blocked":
            return opened

    claimed_minute = p.get("claimed_minute", p.get("offline_minute"))
    server_minute = p.get("server_received_minute", p.get("received_minute", p.get("server_minute", p.get("minute"))))
    at = int(_first(p, "at", default=server_minute or claimed_minute or 0))
    envelope = {k: v for k, v in p.items() if k not in {"attachments", "content"}}
    db.execute(
        "INSERT INTO dr_reports VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (report_id, legacy_id, chain_id, researcher, fingerprint, p.get("encoding_variant"),
         p.get("channel"), claimed_minute, server_minute, None, "pending",
         p.get("discovery_status", "reported"), at, _j(envelope)),
    )
    _domain_event(db, report_id, "report_received", 1, {
        "researcher": researcher, "chain_id": chain_id,
        "channel": p.get("channel"), "fingerprint": fingerprint,
    })

    attachments = []
    for index, attachment in enumerate(p.get("attachments", []) or [], 1):
        attachment_id = attachment.get("attachment_id") or f"{report_id}:attachment:{index}"
        result = _store_attachment(
            db, report_id, attachment_id, attachment.get("content", ""), at,
            bool(attachment.get("contains_customer_traffic", False)),
        )
        attachments.append(result)
        _domain_event(db, attachment_id, "attachment_" + result["status"], 1, {
            "report_id": report_id, "categories": result["categories"],
        })

    receipt = _researcher_receipt(db, report_id, p.get("receipt_id") or f"receipt:{report_id}", at)
    return _ok("submitted", report_id=report_id, legacy=legacy,
               attachments=attachments, receipt=receipt["safe_payload"])


def _add_time_evidence(db, p: Mapping[str, Any]):
    evidence_id = _first(p, "evidence_id", "id")
    report_id = p.get("report_id")
    if not evidence_id or not report_id:
        return _blocked("evidence_and_report_required")
    if not db.execute("SELECT 1 FROM dr_reports WHERE report_id=?", (report_id,)).fetchone():
        return _blocked("unknown_report")
    if db.execute("SELECT 1 FROM dr_time_evidence WHERE evidence_id=?", (evidence_id,)).fetchone():
        return _ok("reused", evidence_id=evidence_id)
    authentic = bool(_first(p, "authentic", "verified", default=True))
    # An offline timestamp without custody proof is not trustworthy.
    if authentic and str(p.get("kind", "")).startswith("offline") and not p.get("proof") and not p.get("custody_id"):
        authentic = False
    trusted = authentic and not p.get("rejected")
    verdict = "trusted" if trusted else "rejected"
    db.execute(
        "INSERT INTO dr_time_evidence VALUES(?,?,?,?,?,?,?,?)",
        (evidence_id, report_id, p.get("kind", "timestamp"), p.get("minute", p.get("at")),
         1 if authentic else 0, 1 if trusted else 0, verdict,
         _j(p.get("detail", {"proof": p.get("proof"), "custody_id": p.get("custody_id")}))),
    )
    _domain_event(db, evidence_id, "timeline_evidence_" + verdict, 1, {"report_id": report_id})
    return _ok("recorded", evidence_id=evidence_id, verdict=verdict)


def _adjudicate_timeline(db, p: Mapping[str, Any]):
    report_id = p.get("report_id")
    report = _dict(db.execute("SELECT * FROM dr_reports WHERE report_id=?", (report_id,)).fetchone())
    if not report:
        return _blocked("unknown_report")
    evidence = [_dict(r) for r in db.execute(
        "SELECT * FROM dr_time_evidence WHERE report_id=? ORDER BY rowid", (report_id,))]
    clock_fault = any(e["kind"] == "server_clock_fault" and e["trusted"] for e in evidence)
    trusted_minutes = []
    for e in evidence:
        if not e["trusted"] or e["minute"] is None:
            continue
        if e["kind"] == "server_clock_fault":
            # A fault attestation can carry the bad clock reading, but that
            # reading is never itself a trustworthy submission minute.
            continue
        if e["kind"] in {"offline_claim", "offline_timestamp"} and not e["authentic"]:
            continue
        trusted_minutes.append(int(e["minute"]))
    if not clock_fault and report["server_minute"] is not None:
        trusted_minutes.append(int(report["server_minute"]))
    if trusted_minutes:
        effective = min(trusted_minutes)
        timeline_status = "adjudicated"
    elif clock_fault:
        # The server clock is known to be wrong and no independent custody or
        # ledger time has replaced it; do not silently revive its timestamp.
        effective = None
        timeline_status = "time_unresolved"
    else:
        effective = report["server_minute"]
        timeline_status = "adjudicated"
    db.execute(
        "UPDATE dr_reports SET effective_minute=?, timeline_status=? WHERE report_id=?",
        (effective, timeline_status, report_id),
    )
    _domain_event(db, report_id, "timeline_" + timeline_status, 1, {
        "effective_minute": effective, "clock_fault": clock_fault,
    })
    order = _timeline_order(db, report.get("chain_id")) if report.get("chain_id") else []
    return _ok(timeline_status, report_id=report_id, effective_minute=effective,
               server_clock_fault=clock_fault, order=order)


def _timeline_order(db, chain_id: Optional[str]):
    if not chain_id:
        return []
    rows = db.execute(
        "SELECT report_id,researcher,"
        "CASE WHEN timeline_status='time_unresolved' THEN NULL "
        "ELSE COALESCE(effective_minute, server_minute) END AS effective_minute,"
        "discovery_status,timeline_status "
        "FROM dr_reports WHERE chain_id=? "
        "ORDER BY CASE WHEN timeline_status='time_unresolved' THEN 1 ELSE 0 END, "
        "CASE WHEN timeline_status='time_unresolved' THEN NULL "
        "ELSE COALESCE(effective_minute, server_minute) END, report_id",
        (chain_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def _priority_order(db, p: Mapping[str, Any]):
    chain_id = p.get("chain_id")
    if not chain_id:
        return _blocked("chain_id_required")
    return _ok("ordered", chain_id=chain_id, order=_timeline_order(db, chain_id))


def _mark_duplicate(db, p: Mapping[str, Any]):
    report_id = p.get("report_id")
    row = db.execute("SELECT * FROM dr_reports WHERE report_id=?", (report_id,)).fetchone()
    if not row:
        return _blocked("unknown_report")
    status = p.get("discovery_status", "duplicate")
    db.execute("UPDATE dr_reports SET discovery_status=? WHERE report_id=?", (status, report_id))
    _domain_event(db, report_id, "discovery_" + status, 1, {"reason": p.get("reason")})
    return _ok(status, report_id=report_id)


def _researcher_receipt(db, report_id: str, receipt_id: str, at: int):
    existing = db.execute("SELECT * FROM dr_receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
    if existing:
        return {"receipt_id": receipt_id, "safe_payload": _load(existing["safe_payload"], {})}
    report = db.execute("SELECT * FROM dr_reports WHERE report_id=?", (report_id,)).fetchone()
    if not report:
        return None
    attachments = [dict(r) for r in db.execute(
        "SELECT attachment_id,status,categories,sha256 FROM dr_attachments WHERE report_id=? ORDER BY rowid",
        (report_id,))]
    # Receipts intentionally contain no report body, headers, traffic or
    # attachment content.  Only safe status metadata leaves the protocol.
    safe_payload = {
        "receipt_id": receipt_id,
        "report_id": report_id,
        "researcher": report["researcher"],
        "chain_id": report["chain_id"],
        "effective_minute": report["effective_minute"],
        "timeline_status": report["timeline_status"],
        "attachments": [{
            "attachment_id": a["attachment_id"],
            "status": a["status"],
            "categories": _load(a["categories"], []),
            "sha256": a["sha256"],
        } for a in attachments],
        "no_customer_data_in_receipt": True,
        "next_state": "awaiting isolated reproduction and rights verification",
    }
    db.execute(
        "INSERT INTO dr_receipts VALUES(?,?,?,?,?,?)",
        (receipt_id, report_id, report["chain_id"], report["researcher"], _j(safe_payload), at),
    )
    _domain_event(db, receipt_id, "receipt_issued", 1, {"report_id": report_id})
    return {"receipt_id": receipt_id, "safe_payload": safe_payload}


def _issue_receipt(db, p: Mapping[str, Any]):
    report_id = p.get("report_id")
    receipt_id = _first(p, "receipt_id", "id", default=f"receipt:{report_id}")
    if not report_id or not db.execute("SELECT 1 FROM dr_reports WHERE report_id=?", (report_id,)).fetchone():
        return _blocked("unknown_report")
    result = _researcher_receipt(db, report_id, receipt_id, int(p.get("at", 0)))
    return _ok("issued", **result)


def _get_receipt_op(db, p: Mapping[str, Any]):
    receipt_id = _first(p, "receipt_id", "id")
    receipt = get_receipt(db, receipt_id) if receipt_id else None
    if not receipt:
        return _blocked("unknown_receipt")
    return _ok("found", receipt=receipt)


def _record_reproduction(db, p: Mapping[str, Any], force_pass: Optional[bool] = None):
    reproduction_id = _first(p, "reproduction_id", "id")
    chain_id = p.get("chain_id")
    if not reproduction_id or not chain_id:
        return _blocked("reproduction_and_chain_required")
    existing = db.execute("SELECT * FROM dr_reproductions WHERE reproduction_id=?", (reproduction_id,)).fetchone()
    if existing:
        return _ok("reused", reproduction_id=reproduction_id, passed=bool(existing["passed"]))
    if not db.execute("SELECT 1 FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone():
        return _blocked("unknown_chain")

    passed = bool(p.get("passed", True)) if force_pass is None else force_pass
    policy_id = p.get("policy_id")
    policy_generation = p.get("policy_generation", p.get("generation"))
    sequence = p.get("request_sequence", p.get("requests", [])) or []
    observed = p.get("observed_result", p.get("observed", {})) or {}
    cleanup = p.get("cleanup_proof", p.get("cleanup", {})) or {}
    affected_versions = list(p.get("affected_versions", []) or [])
    if not affected_versions and policy_id and policy_generation is not None:
        affected_versions = [f"{policy_id}@{policy_generation}"]
    scope_bps = p.get("scope_bps")
    if scope_bps is None:
        scope_bps = SCOPE_BPS.get(str(p.get("scope", "full_chain")).lower(), 10_000)

    failure_reason = p.get("failure_reason")
    if passed:
        missing = []
        if not p.get("isolated_environment"):
            missing.append("isolated_environment")
        if not policy_id or policy_generation is None:
            missing.append("affected_policy_version")
        else:
            policy = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
            if not policy:
                return _blocked("unknown_policy_version", policy_id=policy_id)
            if int(policy["generation"]) != int(policy_generation):
                return _blocked("policy_generation_mismatch",
                                expected=policy["generation"], provided=policy_generation)
        if not isinstance(sequence, list) or not sequence:
            missing.append("executable_request_sequence")
        # An exploit reproduction must observe unauthorized access.  A fixed
        # build verification instead demonstrates that the same sequence is
        # blocked; both are passing reproduction runs.
        if not isinstance(observed, Mapping) or not (
            observed.get("unauthorized") or observed.get("blocked")
        ):
            missing.append("observed_unauthorized_or_blocked_result")
        if not isinstance(cleanup, Mapping) or not cleanup.get("completed"):
            missing.append("cleanup_proof")
        if not affected_versions:
            missing.append("affected_versions")
        if missing:
            return _blocked("reproduction_requirements_missing", missing=missing)

    attempt = p.get("attempt")
    if attempt is None:
        attempt = db.execute("SELECT COUNT(*) FROM dr_reproductions WHERE chain_id=?", (chain_id,)).fetchone()[0] + 1
    at = int(_first(p, "tested_at", "at", default=0))
    policy_snapshot = None
    if policy_id:
        row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        if row:
            policy_snapshot = dict(row)
    db.execute(
        "INSERT INTO dr_reproductions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (reproduction_id, chain_id, p.get("report_id"), int(attempt), 1 if passed else 0,
         p.get("isolated_environment"), policy_id, policy_generation,
         _j(policy_snapshot) if policy_snapshot else None, _j(affected_versions),
         int(scope_bps), _j(sequence), _j(observed), _j(cleanup), at, failure_reason),
    )
    if passed:
        db.execute("UPDATE dr_chains SET status='verified' WHERE chain_id=?", (chain_id,))
        if p.get("report_id"):
            db.execute("UPDATE dr_reports SET chain_id=COALESCE(chain_id,?) WHERE report_id=?",
                       (chain_id, p.get("report_id")))
    _domain_event(db, reproduction_id, "reproduction_passed" if passed else "reproduction_failed",
                  int(attempt), {"chain_id": chain_id, "policy": policy_id, "generation": policy_generation})
    return _ok("verified" if passed else "test_failed", reproduction_id=reproduction_id,
               attempt=attempt, passed=passed, chain_status="verified" if passed else "unverified")


def _add_contribution(db, p: Mapping[str, Any]):
    contribution_id = _first(p, "contribution_id", "id")
    chain_id = p.get("chain_id")
    researcher = p.get("researcher")
    points = int(_first(p, "points", "weight", "share_points", "share_bps", "bps", default=0))
    if points <= 0 and p.get("percentage") is not None:
        points = int(round(float(p["percentage"]) * 100))
    if not contribution_id or not chain_id or not researcher or points <= 0:
        return _blocked("valid_contribution_id_chain_researcher_points_required")
    existing = db.execute("SELECT * FROM dr_contributions WHERE contribution_id=?", (contribution_id,)).fetchone()
    if existing:
        return _ok("reused", contribution_id=contribution_id)
    report = db.execute(
        "SELECT discovery_status FROM dr_reports WHERE chain_id=? AND researcher=?",
        (chain_id, researcher),
    ).fetchone()
    if not report:
        return _blocked("report_required_before_contribution")
    if report["discovery_status"] == "duplicate":
        return _blocked("duplicate_report_has_no_contribution_right")
    evidence_ids = list(p.get("evidence_ids", []) or [])
    if not evidence_ids:
        return _blocked("contribution_evidence_required")
    for evidence_id in evidence_ids:
        ev = db.execute("SELECT * FROM dr_evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
        if not ev:
            return _blocked("unknown_contribution_evidence", evidence_id=evidence_id)
        if ev["researcher"] and ev["researcher"] != researcher:
            return _blocked("evidence_researcher_mismatch", evidence_id=evidence_id)
        if ev["chain_id"] and ev["chain_id"] != chain_id:
            return _blocked("evidence_chain_mismatch", evidence_id=evidence_id)
    kinds = p.get("kinds") or ([p["kind"]] if p.get("kind") else ["unspecified"])
    db.execute(
        "INSERT INTO dr_contributions VALUES(?,?,?,?,?,?,?)",
        (contribution_id, chain_id, researcher, points, _j(kinds), _j(evidence_ids),
         _j(p.get("detail", {}))),
    )
    total = db.execute("SELECT COALESCE(SUM(points),0) FROM dr_contributions WHERE chain_id=?",
                       (chain_id,)).fetchone()[0]
    _domain_event(db, contribution_id, "contribution_recorded", points, {
        "chain_id": chain_id, "researcher": researcher, "evidence_ids": evidence_ids,
    })
    return _ok("recorded", contribution_id=contribution_id, chain_points=total)


def _authorization_state(db, authorization_id: Optional[str] = None,
                         chain_id: Optional[str] = None, researcher: Optional[str] = None):
    if authorization_id:
        return _dict(db.execute("SELECT * FROM dr_authorizations WHERE authorization_id=?",
                                (authorization_id,)).fetchone())
    if chain_id and researcher:
        return _dict(db.execute(
            "SELECT * FROM dr_authorizations WHERE chain_id=? AND researcher=? ORDER BY rowid LIMIT 1",
            (chain_id, researcher)).fetchone())
    return None


def _grant_authorization(db, p: Mapping[str, Any]):
    authorization_id = _first(p, "authorization_id", "id")
    chain_id = p.get("chain_id")
    researcher = p.get("researcher")
    if not authorization_id or not chain_id or not researcher:
        return _blocked("authorization_identity_required")
    existing = _authorization_state(db, authorization_id)
    if existing:
        return _ok("reused", authorization_id=authorization_id, status=existing["status"])
    if p.get("require_contribution", True):
        contribution = db.execute(
            "SELECT 1 FROM dr_contributions WHERE chain_id=? AND researcher=?",
            (chain_id, researcher)).fetchone()
        if not contribution:
            return _blocked("contribution_required_before_authorization")
    at = int(_first(p, "signed_at", "at", default=0))
    scope = p.get("scope", "joint_handling")
    db.execute("INSERT INTO dr_authorizations VALUES(?,?,?,?,?,?,?)",
               (authorization_id, chain_id, researcher, scope, "authorized", at,
                _j(p.get("detail", {"evidence_ids": p.get("evidence_ids", [])}))))
    event_id = p.get("event_id") or f"{authorization_id}:signed:{at}"
    db.execute("INSERT INTO dr_auth_events VALUES(?,?,?,?,?,?,?)",
               (event_id, authorization_id, chain_id, researcher, "signed", at,
                _j(p.get("detail", {}))))
    _domain_event(db, authorization_id, "authorization_signed", 1, {"researcher": researcher})
    return _ok("authorized", authorization_id=authorization_id, status="authorized")


def _authorization_transition(db, p: Mapping[str, Any], kind: str, status: str):
    auth_id = p.get("authorization_id")
    auth = _authorization_state(db, auth_id, p.get("chain_id"), p.get("researcher"))
    if not auth:
        return _blocked("unknown_authorization")
    at = int(_first(p, "at", default=0))
    event_id = p.get("event_id") or f"{auth['authorization_id']}:{kind}:{at}:{p.get('reason', '')}"
    existing_event = db.execute("SELECT 1 FROM dr_auth_events WHERE event_id=?", (event_id,)).fetchone()
    if existing_event:
        return _ok("reused", event_id=event_id, status=auth["status"])
    db.execute("UPDATE dr_authorizations SET status=? WHERE authorization_id=?",
               (status, auth["authorization_id"]))
    db.execute("INSERT INTO dr_auth_events VALUES(?,?,?,?,?,?,?)",
               (event_id, auth["authorization_id"], auth["chain_id"], auth["researcher"],
                kind, at, _j({"reason": p.get("reason"), **p.get("detail", {})})))
    _domain_event(db, auth["authorization_id"], "authorization_" + kind, 1, {"at": at})
    return _ok(status, authorization_id=auth["authorization_id"], event_id=event_id)


def _agreement_row(db, agreement_id: str):
    return _dict(db.execute("SELECT * FROM dr_agreements WHERE agreement_id=?", (agreement_id,)).fetchone())


def _all_contributors_signed(db, chain_id: str, agreement_id: str) -> bool:
    contributors = [r["researcher"] for r in db.execute(
        "SELECT researcher FROM dr_contributions WHERE chain_id=? ORDER BY researcher", (chain_id,))]
    if not contributors:
        return False
    signed = {r["researcher"] for r in db.execute(
        "SELECT researcher FROM dr_agreement_signatures WHERE agreement_id=?", (agreement_id,))}
    return all(name in signed for name in contributors)


def _active_withdrawal(db, chain_id: str) -> Optional[Dict[str, Any]]:
    row = db.execute(
        "SELECT * FROM dr_authorizations WHERE chain_id=? AND status='withdrawn' ORDER BY rowid DESC LIMIT 1",
        (chain_id,)).fetchone()
    return dict(row) if row else None


def _propose_agreement(db, p: Mapping[str, Any]):
    agreement_id = _first(p, "agreement_id", "id")
    chain_id = p.get("chain_id")
    if not agreement_id or not chain_id or not p.get("scheme"):
        return _blocked("agreement_chain_scheme_required")
    existing = _agreement_row(db, agreement_id)
    if existing:
        return _ok("reused", agreement_id=agreement_id, status=existing["status"],
                   gross_amount=existing["gross_amount"])
    chain = db.execute("SELECT * FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone()
    if not chain:
        return _blocked("unknown_chain")
    verified = db.execute(
        "SELECT 1 FROM dr_reproductions WHERE chain_id=? AND passed=1 LIMIT 1", (chain_id,)).fetchone()
    if chain["status"] != "verified" and not verified:
        return _blocked("reproduction_not_verified")
    if _active_withdrawal(db, chain_id):
        return _blocked("authorization_withdrawn")

    try:
        scheme = normalize_scheme(p["scheme"])
    except ValueError:
        return _blocked("unknown_scheme", scheme=p["scheme"])

    calc = calculate_reward(
        base_amount=p.get("base_amount"), amount=p.get("amount"), offer_id=p.get("offer_id"), db=db,
        severity=p.get("severity"), unit=p.get("unit"),
        scope=p.get("scope", "full_chain"), scope_bps=p.get("scope_bps"),
        reproduced_scope_bps=p.get("reproduced_scope_bps"),
        prior_public_overlap_bps=p.get("prior_public_overlap_bps"),
        public_overlap_bps=p.get("public_overlap_bps"),
        existing_public_bps=p.get("existing_public_bps"),
        prior_public_materials=p.get("prior_public_materials"),
        contract_tier=p.get("contract_tier", "standard"), tier=p.get("tier"),
        tier_bps=p.get("tier_bps"), contract_multiplier=p.get("contract_multiplier"),
        scheme=scheme,
    )
    if calc.get("decision") == "unavailable":
        return _blocked("reward_base_unavailable", **calc)
    gross = _first(p, "gross_amount_override", "reward_amount", "total_reward",
                   "pool_amount", "total_amount", "gross_reward", "pool",
                   default=calc["amount"])
    gross = int(gross)
    at = int(_first(p, "selected_at", "at", default=0))
    terms = {
        **SCHEME_RIGHTS[scheme],
        "redaction_required": True,
        "publication_delay": p.get("publication_delay"),
        "confidential_until_fix_and_independent_verification": True,
        "customer_notice_before_exploit_details": True,
    }
    db.execute("INSERT INTO dr_agreements VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (agreement_id, chain_id, scheme, "proposed", p.get("selected_by", "security_lead"),
                at, p.get("offer_id"), calc["base_amount"], gross,
                p.get("currency", calc.get("currency", "CNY")), _j(calc), _j(terms),
                "awaiting_signatures"))
    _domain_event(db, agreement_id, "scheme_proposed", 1, {"scheme": scheme, "gross_amount": gross})
    return _ok("proposed", agreement_id=agreement_id, scheme=scheme,
               gross_amount=gross, calculation=calc, terms=terms)


def _sign_agreement(db, p: Mapping[str, Any]):
    agreement_id = p.get("agreement_id")
    researcher = p.get("researcher")
    signature_id = _first(p, "signature_id", "id",
                          default=f"signature:{agreement_id}:{researcher}")
    agreement = _agreement_row(db, agreement_id)
    if not agreement:
        return _blocked("unknown_agreement")
    if db.execute("SELECT 1 FROM dr_agreement_signatures WHERE signature_id=?", (signature_id,)).fetchone():
        return _ok("reused", signature_id=signature_id)
    auth = _authorization_state(db, chain_id=agreement["chain_id"], researcher=researcher)
    if not auth or auth["status"] != "authorized":
        return _blocked("valid_joint_authorization_required")
    at = int(_first(p, "signed_at", "at", default=0))
    db.execute("INSERT INTO dr_agreement_signatures VALUES(?,?,?,?,?,?)",
               (signature_id, agreement_id, agreement["chain_id"], researcher, at,
                _j(p.get("detail", {}))))
    all_signed = _all_contributors_signed(db, agreement["chain_id"], agreement_id)
    if all_signed and agreement["status"] == "proposed":
        db.execute("UPDATE dr_agreements SET status='authorized', rights_state=? WHERE agreement_id=?",
                   ("ready_for_allocation", agreement_id))
    _domain_event(db, signature_id, "agreement_signed", 1, {"agreement_id": agreement_id})
    return _ok("signed", signature_id=signature_id, all_contributors_signed=all_signed)


def _ledger(db, kind: str, amount: int, at: int, *, agreement_id=None, allocation_id=None,
            chain_id=None, reference=None, detail=None, ledger_id=None):
    if ledger_id is None:
        ledger_id = f"ledger:{kind}:{allocation_id or agreement_id}:{at}:{reference or ''}"
    db.execute("INSERT INTO dr_ledger VALUES(?,?,?,?,?,?,?,?,?)",
               (ledger_id, agreement_id, allocation_id, chain_id, kind, int(amount), at,
                reference, _j(detail or {})))
    return ledger_id


def _withholding_bps_for(p: Mapping[str, Any], researcher: str) -> int:
    table = p.get("withholding") or p.get("withholding_by_researcher") or {}
    if isinstance(table, Mapping) and researcher in table:
        return int(table[researcher])
    return int(_first(p, "withholding_bps", "tax_withholding_bps", default=0))


def _refresh_agreement_rights(db, agreement_id: str):
    agreement = _agreement_row(db, agreement_id)
    if not agreement:
        return None
    allocations = [dict(r) for r in db.execute(
        "SELECT * FROM dr_allocations WHERE agreement_id=? ORDER BY researcher", (agreement_id,))]
    if not allocations:
        return agreement
    all_paid = all(a["status"] == "paid" for a in allocations)
    any_returned = any(a["status"] in {"bounced", "returned", "clawed_back"} for a in allocations)
    if all_paid:
        status = "completed"
        rights_state = ("exclusive_buyout_complete" if agreement["scheme"] == "buyout_exclusive"
                        else "limited_license_complete")
    elif any_returned:
        status = "payment_exception"
        rights_state = "full_rights_not_vested_payment_returned"
    else:
        status = "payment_pending"
        rights_state = "rights_partially_vested_payment_pending"
    db.execute("UPDATE dr_agreements SET status=?, rights_state=? WHERE agreement_id=?",
               (status, rights_state, agreement_id))
    return _agreement_row(db, agreement_id)


def _allocate_reward(db, p: Mapping[str, Any]):
    agreement_id = p.get("agreement_id")
    agreement = _agreement_row(db, agreement_id)
    if not agreement:
        return _blocked("unknown_agreement")
    existing = [dict(r) for r in db.execute(
        "SELECT * FROM dr_allocations WHERE agreement_id=? ORDER BY researcher", (agreement_id,))]
    if existing:
        return _ok("reused", agreement_id=agreement_id, allocations=existing)
    other_settlement = db.execute(
        "SELECT agreement_id FROM dr_allocations WHERE chain_id=? AND agreement_id<>? LIMIT 1",
        (agreement["chain_id"], agreement_id)).fetchone()
    if other_settlement:
        return _blocked("chain_reward_already_allocated",
                        agreement_id=other_settlement["agreement_id"])
    if _active_withdrawal(db, agreement["chain_id"]):
        return _blocked("authorization_withdrawn")
    if not _all_contributors_signed(db, agreement["chain_id"], agreement_id):
        return _blocked("all_contributor_signatures_required")
    effective = db.execute(
        "SELECT 1 FROM dr_agreements WHERE chain_id=? AND agreement_id<>? "
        "AND status IN ('effective','completed')",
        (agreement["chain_id"], agreement_id)).fetchone()
    if effective:
        return _blocked("chain_reward_already_effective")

    contributions = [dict(r) for r in db.execute(
        "SELECT * FROM dr_contributions WHERE chain_id=? ORDER BY researcher",
        (agreement["chain_id"],))]
    duplicate_contributors = [r["researcher"] for r in db.execute(
        "SELECT DISTINCT c.researcher FROM dr_contributions c "
        "WHERE c.chain_id=? AND EXISTS ("
        "  SELECT 1 FROM dr_reports r WHERE r.chain_id=c.chain_id "
        "  AND r.researcher=c.researcher AND r.discovery_status='duplicate'"
        ") AND NOT EXISTS ("
        "  SELECT 1 FROM dr_reports r2 WHERE r2.chain_id=c.chain_id "
        "  AND r2.researcher=c.researcher "
        "  AND r2.discovery_status IN ('co_discoverer','verified','independent')"
        ")", (agreement["chain_id"],))]
    if duplicate_contributors:
        return _blocked("duplicate_report_has_no_contribution_right",
                        researchers=duplicate_contributors)
    split = allocate_by_points(agreement["gross_amount"], contributions)
    at = int(_first(p, "at", "reserved_at", default=agreement["selected_at"] or 0))
    result = []
    for item in split:
        researcher = item["researcher"]
        allocation_id = (p.get("allocation_ids", {}) or {}).get(researcher) \
            if isinstance(p.get("allocation_ids"), Mapping) else None
        allocation_id = allocation_id or f"alloc:{agreement_id}:{researcher}"
        wh_bps = _withholding_bps_for(p, researcher)
        gross = item["amount"]
        withholding = gross * wh_bps // 10_000
        net = gross - withholding
        status = "withheld" if withholding else "reserved"
        db.execute("INSERT INTO dr_allocations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (allocation_id, agreement_id, agreement["chain_id"], researcher,
                    item["contribution_id"], item["points"], item["share_bps"], gross,
                    wh_bps, withholding, net, status, 0, None, None,
                    _j({"share_bps_exact": item["share_bps"]})))
        _ledger(db, "reward_reserved", gross, at, agreement_id=agreement_id,
                allocation_id=allocation_id, chain_id=agreement["chain_id"])
        if withholding:
            _ledger(db, "tax_withheld", withholding, at, agreement_id=agreement_id,
                    allocation_id=allocation_id, chain_id=agreement["chain_id"])
        result.append({"allocation_id": allocation_id, "researcher": researcher,
                       "gross_amount": gross, "withholding_amount": withholding,
                       "net_amount": net, "status": status})
    db.execute("UPDATE dr_agreements SET status='effective', rights_state='payment_pending' WHERE agreement_id=?",
               (agreement_id,))
    _domain_event(db, agreement_id, "reward_allocated", 1, {"total": agreement["gross_amount"]})
    return _ok("allocated", agreement_id=agreement_id, allocations=result,
               total_gross=sum(x["gross_amount"] for x in result))


def _find_allocation(db, p: Mapping[str, Any]):
    if p.get("allocation_id"):
        return _dict(db.execute("SELECT * FROM dr_allocations WHERE allocation_id=?",
                                (p["allocation_id"],)).fetchone())
    if p.get("agreement_id") and p.get("researcher"):
        return _dict(db.execute(
            "SELECT * FROM dr_allocations WHERE agreement_id=? AND researcher=?",
            (p["agreement_id"], p["researcher"])).fetchone())
    return None


def _withhold_tax(db, p: Mapping[str, Any]):
    allocation = _find_allocation(db, p)
    if not allocation:
        return _blocked("unknown_allocation")
    if allocation["status"] in {"paid", "payment_sent"}:
        return _blocked("cannot_withhold_after_payment_attempt")
    bps = int(_first(p, "withholding_bps", "tax_withholding_bps",
                     default=allocation["withholding_bps"] or 0))
    withholding = int(_first(p, "withholding_amount",
                            default=allocation["gross_amount"] * bps // 10_000))
    if withholding < 0 or withholding > allocation["gross_amount"]:
        return _blocked("invalid_withholding_amount")
    net = allocation["gross_amount"] - withholding
    at = int(_first(p, "at", default=0))
    db.execute(
        "UPDATE dr_allocations SET withholding_bps=?, withholding_amount=?, net_amount=?, status='withheld' "
        "WHERE allocation_id=?",
        (bps, withholding, net, allocation["allocation_id"]))
    if withholding and not db.execute(
        "SELECT 1 FROM dr_ledger WHERE allocation_id=? AND kind='tax_withheld'",
        (allocation["allocation_id"],)).fetchone():
        _ledger(db, "tax_withheld", withholding, at,
                agreement_id=allocation["agreement_id"], allocation_id=allocation["allocation_id"],
                chain_id=allocation["chain_id"])
    _domain_event(db, allocation["allocation_id"], "tax_withheld", 1, {"amount": withholding})
    return _ok("withheld", allocation_id=allocation["allocation_id"],
               withholding_amount=withholding, net_amount=net)


def _remit_tax(db, p: Mapping[str, Any]):
    allocation = _find_allocation(db, p)
    if not allocation:
        return _blocked("unknown_allocation")
    receipt_id = _first(p, "receipt_id", "id",
                        default=f"tax-receipt:{allocation['allocation_id']}:{p.get('at', 0)}")
    existing = db.execute("SELECT * FROM dr_tax_receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
    if existing:
        return _ok("reused", receipt_id=receipt_id)
    amount = int(_first(p, "amount", default=allocation["withholding_amount"]))
    at = int(_first(p, "at", default=0))
    reference = p.get("tax_reference", p.get("reference", f"tax:{receipt_id}"))
    db.execute("INSERT INTO dr_tax_receipts VALUES(?,?,?,?,?,?,?)",
               (receipt_id, allocation["allocation_id"], allocation["agreement_id"], amount, at,
                reference, _j(p.get("detail", {}))))
    db.execute("UPDATE dr_allocations SET tax_receipt_id=? WHERE allocation_id=?",
               (receipt_id, allocation["allocation_id"]))
    _ledger(db, "tax_remitted", amount, at, agreement_id=allocation["agreement_id"],
            allocation_id=allocation["allocation_id"], chain_id=allocation["chain_id"],
            reference=reference, ledger_id=f"ledger:tax_remitted:{receipt_id}")
    _domain_event(db, receipt_id, "tax_receipt_issued", 1, {"amount": amount})
    return _ok("tax_remitted", receipt_id=receipt_id, amount=amount)


def _pay_allocation(db, p: Mapping[str, Any]):
    allocation = _find_allocation(db, p)
    if not allocation:
        return _blocked("unknown_allocation")
    payment_id = _first(p, "payment_id", "id")
    if not payment_id:
        return _blocked("payment_id_required")
    existing_payment = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?",
                                        (payment_id,)).fetchone())
    if existing_payment:
        return _ok("reused", payment=existing_payment)
    if allocation["status"] == "paid":
        return _blocked("allocation_already_paid", allocation_id=allocation["allocation_id"])
    if allocation["status"] in {"bounced", "returned"}:
        return _blocked("payment_returned_use_reissue", allocation_id=allocation["allocation_id"])
    amount = int(_first(p, "amount", default=allocation["net_amount"]))
    if amount != allocation["net_amount"] and not p.get("allow_amount_override"):
        return _blocked("net_amount_mismatch", expected=allocation["net_amount"], provided=amount)
    at = int(_first(p, "at", "paid_at", default=0))
    confirmed = bool(p.get("confirmed", True))
    attempt = db.execute("SELECT COUNT(*) FROM dr_payments WHERE allocation_id=?",
                        (allocation["allocation_id"],)).fetchone()[0] + 1
    reference = p.get("bank_reference") or f"bank-ref:{payment_id}"
    status = "paid" if confirmed else "sent"
    db.execute("INSERT INTO dr_payments VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (payment_id, allocation["allocation_id"], allocation["agreement_id"], attempt,
                amount, status, reference, None, at, at if confirmed else None,
                _j(p.get("detail", {}))))
    db.execute("UPDATE dr_allocations SET status=?, rights_vested=?, current_payment_id=? WHERE allocation_id=?",
               ("paid" if confirmed else "payment_sent", 1 if confirmed else 0,
                payment_id, allocation["allocation_id"]))
    _ledger(db, "actual_payment" if confirmed else "bank_transfer_sent", amount, at,
            agreement_id=allocation["agreement_id"], allocation_id=allocation["allocation_id"],
            chain_id=allocation["chain_id"], reference=reference,
            ledger_id=f"ledger:{'paid' if confirmed else 'sent'}:{payment_id}")
    agreement = _refresh_agreement_rights(db, allocation["agreement_id"])
    _domain_event(db, payment_id, "bank_payment_" + status, attempt, {"amount": amount})
    return _ok(status, payment_id=payment_id, allocation_id=allocation["allocation_id"],
               amount=amount, bank_reference=reference,
               agreement_status=agreement["status"] if agreement else None,
               rights_state=agreement["rights_state"] if agreement else None)


def _confirm_payment(db, p: Mapping[str, Any]):
    payment_id = p.get("payment_id")
    payment = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?", (payment_id,)).fetchone())
    if not payment:
        return _blocked("unknown_payment")
    if payment["status"] == "paid":
        return _ok("reused", payment_id=payment_id)
    at = int(_first(p, "at", "settled_at", default=0))
    db.execute("UPDATE dr_payments SET status='paid', settled_at=? WHERE payment_id=?", (at, payment_id))
    db.execute("UPDATE dr_allocations SET status='paid', rights_vested=1 WHERE allocation_id=?",
               (payment["allocation_id"],))
    _ledger(db, "actual_payment", payment["amount"], at,
            agreement_id=payment["agreement_id"], allocation_id=payment["allocation_id"],
            reference=payment["bank_reference"], ledger_id=f"ledger:paid:{payment_id}")
    agreement = _refresh_agreement_rights(db, payment["agreement_id"])
    return _ok("paid", payment_id=payment_id, rights_state=agreement["rights_state"] if agreement else None)


def _bounce_payment(db, p: Mapping[str, Any]):
    payment_id = _first(p, "payment_id", "id")
    payment = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?", (payment_id,)).fetchone())
    if not payment:
        return _blocked("unknown_payment")
    at = int(_first(p, "at", "returned_at", default=0))
    if payment["status"] in {"bounced", "returned"}:
        return _ok("reused", payment_id=payment_id, status=payment["status"])
    db.execute("UPDATE dr_payments SET status='bounced', detail=? WHERE payment_id=?",
               (_j({**_load(payment["detail"], {}), "bounce_reason": p.get("reason"), "bounced_at": at}),
                payment_id))
    db.execute("UPDATE dr_allocations SET status='bounced', rights_vested=0 WHERE allocation_id=?",
               (payment["allocation_id"],))
    _ledger(db, "payment_returned", payment["amount"], at,
            agreement_id=payment["agreement_id"], allocation_id=payment["allocation_id"],
            reference=payment["bank_reference"],
            ledger_id=f"ledger:returned:{payment_id}", detail={"reason": p.get("reason")})
    agreement = _refresh_agreement_rights(db, payment["agreement_id"])
    _domain_event(db, payment_id, "payment_bounced", payment["attempt"], {"reason": p.get("reason")})
    return _ok("bounced", payment_id=payment_id, allocation_id=payment["allocation_id"],
               rights_state=agreement["rights_state"] if agreement else None,
               buyout_complete=bool(agreement and agreement["rights_state"] == "exclusive_buyout_complete"))


def _reissue_payment(db, p: Mapping[str, Any]):
    new_payment_id = _first(p, "payment_id", "id", "new_payment_id")
    original_id = p.get("reissue_of", p.get("original_payment_id"))
    original = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?", (original_id,)).fetchone())
    if not original:
        return _blocked("unknown_original_payment")
    if original["status"] not in {"bounced", "returned"}:
        return _blocked("original_payment_not_returned", status=original["status"])
    if db.execute("SELECT 1 FROM dr_payments WHERE payment_id=?", (new_payment_id,)).fetchone():
        return _ok("reused", payment_id=new_payment_id)
    allocation = _dict(db.execute("SELECT * FROM dr_allocations WHERE allocation_id=?",
                                  (original["allocation_id"],)).fetchone())
    at = int(_first(p, "at", "paid_at", default=0))
    reference = p.get("bank_reference") or f"bank-ref:{new_payment_id}"
    attempt = original["attempt"] + 1
    db.execute("INSERT INTO dr_payments VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (new_payment_id, allocation["allocation_id"], allocation["agreement_id"], attempt,
                original["amount"], "paid", reference, original_id, at, at, _j({"reissued": True})))
    detail = {**_load(original["detail"], {}), "replaced_by": new_payment_id}
    db.execute("UPDATE dr_payments SET detail=? WHERE payment_id=?", (_j(detail), original_id))
    db.execute("UPDATE dr_allocations SET status='paid', rights_vested=1, current_payment_id=? WHERE allocation_id=?",
               (new_payment_id, allocation["allocation_id"]))
    _ledger(db, "reissued_payment", original["amount"], at,
            agreement_id=allocation["agreement_id"], allocation_id=allocation["allocation_id"],
            reference=reference, ledger_id=f"ledger:reissued:{new_payment_id}")
    agreement = _refresh_agreement_rights(db, allocation["agreement_id"])
    _domain_event(db, new_payment_id, "payment_reissued", attempt, {"original": original_id})
    return _ok("paid", payment_id=new_payment_id, original_payment_id=original_id,
               rights_state=agreement["rights_state"] if agreement else None)


def _clawback_allocation(db, p: Mapping[str, Any]):
    payment = None
    payment_id = p.get("payment_id")
    if payment_id:
        payment = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?",
                                   (payment_id,)).fetchone())
        if not payment:
            return _blocked("unknown_payment")
        allocation = _dict(db.execute("SELECT * FROM dr_allocations WHERE allocation_id=?",
                                      (payment["allocation_id"],)).fetchone())
    else:
        allocation = _find_allocation(db, p)
        if allocation and allocation.get("current_payment_id"):
            payment = _dict(db.execute("SELECT * FROM dr_payments WHERE payment_id=?",
                                       (allocation["current_payment_id"],)).fetchone())
    if not allocation:
        return _blocked("unknown_allocation")
    if not payment or payment["status"] != "paid":
        return _blocked("only_cleared_payment_can_be_returned_or_clawed_back")
    at = int(_first(p, "at", "returned_at", default=0))
    amount = int(_first(p, "amount", default=payment["amount"]))
    event_id = _first(p, "event_id", "id",
                      default=f"clawback:{payment['payment_id']}:{at}")
    if db.execute("SELECT 1 FROM dr_ledger WHERE ledger_id=?", (event_id,)).fetchone():
        return _ok("reused", event_id=event_id)
    db.execute("UPDATE dr_payments SET status='returned', detail=? WHERE payment_id=?",
               (_j({**_load(payment["detail"], {}),
                    "return_reason": p.get("reason"), "returned_at": at}),
                payment["payment_id"]))
    db.execute("UPDATE dr_allocations SET status='returned', rights_vested=0 WHERE allocation_id=?",
               (allocation["allocation_id"],))
    _ledger(db, "reward_returned", amount, at,
            agreement_id=allocation["agreement_id"], allocation_id=allocation["allocation_id"],
            chain_id=allocation["chain_id"], reference=payment["bank_reference"],
            ledger_id=event_id, detail={"reason": p.get("reason")})
    agreement = _refresh_agreement_rights(db, allocation["agreement_id"])
    _domain_event(db, payment["payment_id"], "reward_returned", 1, {"amount": amount})
    return _ok("returned", allocation_id=allocation["allocation_id"],
               rights_state=agreement["rights_state"] if agreement else None)


def _fix_event(db, event_id: str, fix: Mapping[str, Any], kind: str, at: int, detail: Optional[dict] = None):
    db.execute("INSERT INTO dr_fix_events VALUES(?,?,?,?,?,?)",
               (event_id, fix["fix_id"], fix["chain_id"], kind, at, _j(detail or {})))
    _domain_event(db, fix["fix_id"], "fix_" + kind, 1, detail or {})


def _record_fix(db, p: Mapping[str, Any]):
    fix_id = _first(p, "fix_id", "id")
    chain_id = p.get("chain_id")
    if not fix_id or not chain_id:
        return _blocked("fix_and_chain_required")
    if db.execute("SELECT 1 FROM dr_fixes WHERE fix_id=?", (fix_id,)).fetchone():
        return _ok("reused", fix_id=fix_id)
    row = db.execute("SELECT * FROM dr_fixes WHERE fix_id=?", (fix_id,)).fetchone()
    if row:
        return _ok("reused", fix_id=fix_id)

    repro = db.execute(
        "SELECT * FROM dr_reproductions WHERE chain_id=? AND passed=1 ORDER BY rowid DESC LIMIT 1",
        (chain_id,)).fetchone()
    affected_versions = list(p.get("affected_versions", []) or [])
    if not affected_versions and repro:
        affected_versions = _load(repro["affected_versions"], [])
    if repro:
        actual_versions = _load(repro["affected_versions"], [])
        if actual_versions and set(map(str, affected_versions)) != set(map(str, actual_versions)):
            return _blocked("affected_versions_mismatch",
                            actual=actual_versions, provided=affected_versions)
    if not affected_versions:
        return _blocked("affected_versions_required")

    policy_id = p.get("policy_id")
    fixed_generation = p.get("fixed_generation", p.get("generation"))
    if policy_id and fixed_generation is not None:
        policy = db.execute("SELECT generation FROM policies WHERE id=?", (policy_id,)).fetchone()
        if not policy:
            return _blocked("unknown_policy_version", policy_id=policy_id)
        if int(policy["generation"]) != int(fixed_generation):
            return _blocked("fixed_policy_generation_mismatch",
                            expected=policy["generation"], provided=fixed_generation)

    at = int(_first(p, "deployed_at", "at", default=0))
    status = "deployed" if p.get("deployed", True) else "prepared"
    db.execute("INSERT INTO dr_fixes VALUES(?,?,?,?,?,?,?,?,?,?)",
               (fix_id, chain_id, policy_id, fixed_generation, _j(affected_versions), status,
                at if status == "deployed" else None, None, None, _j(p.get("detail", {}))))
    event_id = p.get("event_id") or f"{fix_id}:{status}:{at}"
    fix = {"fix_id": fix_id, "chain_id": chain_id}
    _fix_event(db, event_id, fix, status, at, {"fixed_generation": fixed_generation})
    return _ok(status, fix_id=fix_id, affected_versions=affected_versions)


def _verify_fix(db, p: Mapping[str, Any]):
    fix_id = p.get("fix_id")
    fix = _dict(db.execute("SELECT * FROM dr_fixes WHERE fix_id=?", (fix_id,)).fetchone())
    if not fix:
        return _blocked("unknown_fix")
    reproduction_id = p.get("verification_reproduction_id", p.get("reproduction_id"))
    repro = None
    if reproduction_id:
        repro = _dict(db.execute("SELECT * FROM dr_reproductions WHERE reproduction_id=?",
                                 (reproduction_id,)).fetchone())
    elif fix["verification_reproduction_id"]:
        repro = _dict(db.execute("SELECT * FROM dr_reproductions WHERE reproduction_id=?",
                                 (fix["verification_reproduction_id"],)).fetchone())
    if not repro or not repro["passed"]:
        return _blocked("passing_independent_verification_reproduction_required")
    if fix["fixed_generation"] is not None and repro["policy_generation"] is not None \
            and int(repro["policy_generation"]) != int(fix["fixed_generation"]):
        return _blocked("verification_wrong_policy_generation")
    observed = _load(repro["observed_result"], {})
    if observed.get("unauthorized") is not False and not observed.get("blocked"):
        return _blocked("verification_must_show_attack_blocked")
    if not p.get("independent", p.get("independent_verification", False)):
        return _blocked("independent_verification_required")
    verifier = p.get("verifier")
    researchers = {r["researcher"] for r in db.execute(
        "SELECT researcher FROM dr_reports WHERE chain_id=?", (fix["chain_id"],))}
    if verifier in researchers:
        return _blocked("verifier_must_be_independent_from_researchers")

    at = int(_first(p, "at", "verified_at", default=0))
    kind = "reverified" if fix["status"] == "rolled_back" else "verified"
    db.execute("UPDATE dr_fixes SET status='verified', verified_at=?, verification_reproduction_id=? WHERE fix_id=?",
               (at, repro["reproduction_id"], fix_id))
    event_id = p.get("event_id") or f"{fix_id}:{kind}:{at}"
    _fix_event(db, event_id, fix, kind, at, {"verifier": verifier, "reproduction": repro["reproduction_id"]})
    return _ok("verified", fix_id=fix_id, status="verified")


def _rollback_fix(db, p: Mapping[str, Any]):
    fix_id = p.get("fix_id")
    fix = _dict(db.execute("SELECT * FROM dr_fixes WHERE fix_id=?", (fix_id,)).fetchone())
    if not fix:
        return _blocked("unknown_fix")
    at = int(_first(p, "at", default=0))
    event_id = _first(p, "event_id", "id", default=f"{fix_id}:rollback:{at}")
    if db.execute("SELECT 1 FROM dr_fix_events WHERE event_id=?", (event_id,)).fetchone():
        return _ok("reused", event_id=event_id)
    db.execute("UPDATE dr_fixes SET status='rolled_back' WHERE fix_id=?", (fix_id,))
    _fix_event(db, event_id, fix, "rolled_back", at, {
        "reason": p.get("reason"), "restored_generation": p.get("restored_generation"),
    })
    return _ok("rolled_back", fix_id=fix_id, publication_gate="verification_required_again")


def _redeploy_fix(db, p: Mapping[str, Any]):
    fix_id = p.get("fix_id")
    fix = _dict(db.execute("SELECT * FROM dr_fixes WHERE fix_id=?", (fix_id,)).fetchone())
    if not fix:
        return _blocked("unknown_fix")
    at = int(_first(p, "at", default=0))
    event_id = _first(p, "event_id", "id", default=f"{fix_id}:redeployed:{at}")
    db.execute("UPDATE dr_fixes SET status='deployed' WHERE fix_id=?", (fix_id,))
    _fix_event(db, event_id, fix, "redeployed", at, {"reason": p.get("reason")})
    return _ok("deployed", fix_id=fix_id)


def _notice_view(row) -> Dict[str, Any]:
    item = dict(row)
    for key in ("affected_versions", "mitigation_steps", "detail"):
        item[key] = _load(item[key], [] if key != "detail" else {})
    item["contains_exploit_details"] = bool(item["contains_exploit_details"])
    item["actionable_mitigation"] = bool(item["actionable_mitigation"])
    return item


def _issue_notice(db, p: Mapping[str, Any]):
    notice_id = _first(p, "notice_id", "id")
    chain_id = p.get("chain_id")
    if not notice_id or not chain_id:
        return _blocked("notice_and_chain_required")
    if db.execute("SELECT 1 FROM dr_notices WHERE notice_id=?", (notice_id,)).fetchone():
        return _blocked("notice_id_already_used_use_new_version_identity")
    chain = db.execute("SELECT 1 FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone()
    if not chain:
        return _blocked("unknown_chain")

    kind = p.get("kind", "protection_notice")
    kind = {"protection": "protection_notice", "advisory": "customer_advisory"}.get(kind, kind)
    affected_versions = list(p.get("affected_versions", []) or [])
    repro = db.execute(
        "SELECT * FROM dr_reproductions WHERE chain_id=? AND passed=1 ORDER BY rowid DESC LIMIT 1",
        (chain_id,)).fetchone()
    if not affected_versions and repro:
        affected_versions = _load(repro["affected_versions"], [])
    if repro:
        actual = _load(repro["affected_versions"], [])
        if actual and set(map(str, affected_versions)) != set(map(str, actual)):
            return _blocked("affected_versions_mismatch", actual=actual, provided=affected_versions)

    body = p.get("body", p.get("body_safe", ""))
    steps = list(p.get("mitigation_steps", []) or [])
    unsafe = assert_external_safe({"body": body, "mitigation_steps": steps})
    if unsafe:
        return _blocked("notice_contains_unsafe_data", categories=unsafe)
    contains_details = bool(p.get("contains_exploit_details", False))
    if kind in {"protection_notice", "customer_advisory"} and contains_details:
        return _blocked("customer_notice_must_not_contain_exploit_details")

    actionable = bool(steps) and all(
        (isinstance(step, str) and step.strip() and step.strip().lower() not in {"upgrade", "tbd", "fix"})
        or (isinstance(step, Mapping) and step.get("action"))
        for step in steps
    )
    if kind == "customer_advisory" and p.get("require_actionable", True) and not actionable:
        return _blocked("actual_mitigation_steps_required")

    version = int(p.get("version", db.execute(
        "SELECT COUNT(*) FROM dr_notices WHERE chain_id=? AND kind=?", (chain_id, kind)).fetchone()[0] + 1))
    at = int(_first(p, "issued_at", "at", default=0))
    body_safe = body if isinstance(body, str) else _j(redact_sensitive(body))
    db.execute("INSERT INTO dr_notices VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
               (notice_id, chain_id, kind, version, _j(affected_versions), _j(steps),
                body_safe, 1 if contains_details else 0, 1 if actionable else 0,
                p.get("replaces_notice_id"), at, _j(p.get("detail", {"title": p.get("title")}))))
    _domain_event(db, notice_id, "notice_issued", version, {"kind": kind})
    row = db.execute("SELECT * FROM dr_notices WHERE notice_id=?", (notice_id,)).fetchone()
    return _ok("issued", notice=_notice_view(row))


def _deliver_notice(db, p: Mapping[str, Any]):
    delivery_id = _first(p, "delivery_id", "id")
    notice_id = p.get("notice_id")
    if not delivery_id or not notice_id:
        return _blocked("delivery_and_notice_required")
    if db.execute("SELECT 1 FROM dr_notice_deliveries WHERE delivery_id=?", (delivery_id,)).fetchone():
        return _ok("reused", delivery_id=delivery_id)
    if not db.execute("SELECT 1 FROM dr_notices WHERE notice_id=?", (notice_id,)).fetchone():
        return _blocked("unknown_notice")
    at = int(_first(p, "delivered_at", "at", default=0))
    audience = p.get("audience", p.get("customer", "all_affected_customers"))
    channel = p.get("channel", "status_page_and_email")
    db.execute("INSERT INTO dr_notice_deliveries VALUES(?,?,?,?,?,?)",
               (delivery_id, notice_id, audience, channel, at, _j(p.get("detail", {}))))
    _domain_event(db, delivery_id, "notice_delivered", 1, {"notice_id": notice_id})
    return _ok("delivered", delivery_id=delivery_id, notice_id=notice_id, audience=audience)


def _publication_view(row) -> Dict[str, Any]:
    item = dict(row)
    item["attribution"] = _load(item["attribution"], {})
    item["detail"] = _load(item["detail"], {})
    item["requires_customer_advisory"] = bool(item["requires_customer_advisory"])
    return item


def _schedule_publication(db, p: Mapping[str, Any]):
    publication_id = _first(p, "publication_id", "id")
    agreement_id = p.get("agreement_id")
    chain_id = p.get("chain_id")
    agreement = None
    if agreement_id:
        agreement = _agreement_row(db, agreement_id)
        if not agreement:
            return _blocked("unknown_agreement")
        chain_id = chain_id or agreement["chain_id"]
    if not publication_id or not chain_id:
        return _blocked("publication_identity_and_chain_required")
    due = _first(p, "due", "scheduled_for", "publication_date")
    if due is None:
        return _blocked("publication_date_required")
    if db.execute("SELECT 1 FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone():
        return _ok("reused", publication_id=publication_id)

    kind = p.get("kind", "researcher_note")
    body = p.get("body", p.get("redacted_note", p.get("body_safe", "")))
    unsafe = assert_external_safe(body)
    if unsafe:
        return _blocked("publication_contains_unsafe_data", categories=unsafe)
    if kind == "researcher_note":
        if not agreement or agreement["scheme"] != "limited_internal":
            return _blocked("researcher_publication_not_licensed")
        if not p.get("redacted", False):
            return _blocked("redacted_researcher_note_required")
    license_name = p.get("license") or (_load(agreement["terms"], {}).get("platform_right") if agreement else "unknown")
    require_advisory = 1 if kind == "researcher_note" and agreement and agreement["scheme"] == "limited_internal" \
        else int(bool(p.get("requires_customer_advisory", False)))
    at = int(_first(p, "at", "scheduled_at", default=int(due)))
    attribution = p.get("attribution", {"researchers": p.get("researchers", [])})
    db.execute("INSERT INTO dr_publications VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (publication_id, chain_id, agreement_id, kind, license_name, p.get("title"),
                body if isinstance(body, str) else _j(body), _j(attribution),
                "awaiting_researcher_voice", int(due), int(due), None, "scheduled",
                require_advisory, _j(p.get("detail", {}))))
    event_id = p.get("event_id") or f"{publication_id}:scheduled:{at}"
    db.execute("INSERT INTO dr_pub_events VALUES(?,?,?,?,?,?,?,?,?)",
               (event_id, publication_id, chain_id, "scheduled", at, None, int(due),
                p.get("reason"), _j({})))
    _domain_event(db, publication_id, "publication_scheduled", 1, {"due": due})
    row = db.execute("SELECT * FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone()
    return _ok("scheduled", publication=_publication_view(row))


def _record_voice(db, p: Mapping[str, Any]):
    voice_id = _first(p, "voice_id", "id")
    publication_id = p.get("publication_id")
    researcher = p.get("researcher")
    if not voice_id or not publication_id or not researcher:
        return _blocked("voice_identity_required")
    pub = db.execute("SELECT * FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone()
    if not pub:
        return _blocked("unknown_publication")
    if db.execute("SELECT 1 FROM dr_voice_records WHERE voice_id=?", (voice_id,)).fetchone():
        return _ok("reused", voice_id=voice_id)
    at = int(_first(p, "at", "recorded_at", default=0))
    approved = bool(p.get("approved", p.get("approval", False)))
    db.execute("INSERT INTO dr_voice_records VALUES(?,?,?,?,?,?,?,?)",
               (voice_id, publication_id, researcher, p.get("kind", "approval"),
                p.get("statement"), 1 if approved else 0, at, _j(p.get("detail", {}))))
    required = {r["researcher"] for r in db.execute(
        "SELECT researcher FROM dr_contributions WHERE chain_id=?", (pub["chain_id"],))}
    approved_researchers = {r["researcher"] for r in db.execute(
        "SELECT DISTINCT researcher FROM dr_voice_records WHERE publication_id=? AND approved=1",
        (publication_id,))}
    voice_state = "all_researchers_approved" if required and required <= approved_researchers else "voice_recorded"
    db.execute("UPDATE dr_publications SET voice_state=? WHERE publication_id=?",
               (voice_state, publication_id))
    _domain_event(db, voice_id, "researcher_voice_recorded", 1, {"approved": approved})
    return _ok("recorded", voice_id=voice_id, voice_state=voice_state)


def _extend_publication(db, p: Mapping[str, Any]):
    publication_id = p.get("publication_id")
    event_id = _first(p, "event_id", "id")
    new_due = _first(p, "new_due", "new_date", "scheduled_for")
    if not publication_id or not event_id or new_due is None:
        return _blocked("extension_identity_and_new_date_required")
    pub = _dict(db.execute("SELECT * FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone())
    if not pub:
        return _blocked("unknown_publication")
    if pub["status"] == "published":
        return _blocked("already_published")
    if not p.get("reason"):
        return _blocked("extension_reason_required")
    if int(new_due) <= int(pub["current_due"]):
        return _blocked("extension_must_be_later")
    if db.execute("SELECT 1 FROM dr_pub_events WHERE event_id=?", (event_id,)).fetchone():
        return _ok("reused", event_id=event_id)
    at = int(_first(p, "at", default=0))
    db.execute("UPDATE dr_publications SET current_due=?, status='extended' WHERE publication_id=?",
               (int(new_due), publication_id))
    db.execute("INSERT INTO dr_pub_events VALUES(?,?,?,?,?,?,?,?,?)",
               (event_id, publication_id, pub["chain_id"], "extended", at,
                pub["current_due"], int(new_due), p.get("reason"), _j({})))
    _domain_event(db, publication_id, "publication_extended", 1,
                  {"old": pub["current_due"], "new": new_due})
    return _ok("extended", publication_id=publication_id, original_due=pub["original_due"],
               current_due=int(new_due))


def _publish_publication(db, p: Mapping[str, Any]):
    publication_id = _first(p, "publication_id", "id")
    pub_row = db.execute("SELECT * FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone()
    if not pub_row:
        return _blocked("unknown_publication")
    pub = _publication_view(pub_row)
    if pub["status"] == "published":
        return _ok("reused", publication=pub)
    at = int(_first(p, "at", "now", "published_at", default=0))
    if at < pub["current_due"] and not p.get("early", False):
        return _blocked("before_publication_date", due=pub["current_due"], at=at)
    if _active_withdrawal(db, pub["chain_id"]):
        return _blocked("authorization_withdrawn")

    fix = db.execute("SELECT * FROM dr_fixes WHERE chain_id=? ORDER BY rowid DESC LIMIT 1",
                     (pub["chain_id"],)).fetchone()
    if not fix:
        return _blocked("fix_required_before_publication")
    if fix["status"] == "rolled_back":
        return _blocked("patch_rolled_back_reverify_before_publication")
    if fix["status"] != "verified":
        return _blocked("fix_not_independently_verified", fix_status=fix["status"])

    agreement = _agreement_row(db, pub["agreement_id"]) if pub["agreement_id"] else None
    if not agreement or agreement["status"] != "completed":
        return _blocked("cleared_reward_and_rights_required",
                        rights_state=agreement["rights_state"] if agreement else None)

    if pub["kind"] == "researcher_note":
        if pub["voice_state"] != "all_researchers_approved":
            return _blocked("all_researcher_voices_must_approve")
        if pub["requires_customer_advisory"]:
            advisory = db.execute(
                "SELECT n.*, MIN(d.delivered_at) AS first_delivered FROM dr_notices n "
                "JOIN dr_notice_deliveries d ON d.notice_id=n.notice_id "
                "WHERE n.chain_id=? AND n.kind='customer_advisory' AND n.actionable_mitigation=1 "
                "GROUP BY n.notice_id ORDER BY first_delivered LIMIT 1",
                (pub["chain_id"],)).fetchone()
            if not advisory or advisory["first_delivered"] is None:
                return _blocked("customer_advisory_with_mitigation_required_before_deadline")
            # Extensions move the researcher publication date, but do not
            # retroactively erase the originally promised customer-advisory
            # deadline.
            if int(advisory["first_delivered"]) > int(pub["original_due"]):
                return _blocked("customer_advisory_missed_original_deadline",
                                delivered_at=advisory["first_delivered"], due=pub["original_due"])

    delivered_notice = db.execute(
        "SELECT 1 FROM dr_notice_deliveries d JOIN dr_notices n ON n.notice_id=d.notice_id "
        "WHERE n.chain_id=? LIMIT 1", (pub["chain_id"],)).fetchone()
    if not delivered_notice:
        return _blocked("customer_notification_required")

    unsafe = assert_external_safe(pub["body_safe"])
    if unsafe:
        return _blocked("publication_contains_unsafe_data", categories=unsafe)

    db.execute("UPDATE dr_publications SET status='published', published_at=? WHERE publication_id=?",
               (at, publication_id))
    event_id = p.get("event_id") or f"{publication_id}:published:{at}"
    db.execute("INSERT INTO dr_pub_events VALUES(?,?,?,?,?,?,?,?,?)",
               (event_id, publication_id, pub["chain_id"], "published", at,
                pub["current_due"], pub["current_due"], p.get("reason"), _j({})))
    _domain_event(db, publication_id, "publication_published", 1, {"at": at})
    row = db.execute("SELECT * FROM dr_publications WHERE publication_id=?", (publication_id,)).fetchone()
    return _ok("published", publication=_publication_view(row))


def _state(db, p: Mapping[str, Any]):
    chain_id = p.get("chain_id")
    if not chain_id:
        return _blocked("chain_id_required")
    chain = _dict(db.execute("SELECT * FROM dr_chains WHERE chain_id=?", (chain_id,)).fetchone())
    if not chain:
        return _blocked("unknown_chain")
    return _ok("state", chain=chain,
               timeline=_timeline_order(db, chain_id),
               reports=[dict(r) for r in db.execute("SELECT * FROM dr_reports WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               contributions=[dict(r) for r in db.execute("SELECT * FROM dr_contributions WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               agreements=[_agreement_row(db, r["agreement_id"]) for r in db.execute(
                   "SELECT agreement_id FROM dr_agreements WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               allocations=[dict(r) for r in db.execute("SELECT * FROM dr_allocations WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               payments=[dict(r) for r in db.execute("SELECT * FROM dr_payments WHERE agreement_id IN "
                                                     "(SELECT agreement_id FROM dr_agreements WHERE chain_id=?) ORDER BY rowid",
                                                     (chain_id,))],
               tax_receipts=[dict(r) for r in db.execute("SELECT * FROM dr_tax_receipts WHERE agreement_id IN "
                                                         "(SELECT agreement_id FROM dr_agreements WHERE chain_id=?) ORDER BY rowid",
                                                         (chain_id,))],
               ledger=[dict(r) for r in db.execute("SELECT * FROM dr_ledger WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               fixes=[dict(r) for r in db.execute("SELECT * FROM dr_fixes WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               notices=[_notice_view(r) for r in db.execute("SELECT * FROM dr_notices WHERE chain_id=? ORDER BY rowid", (chain_id,))],
               publications=[_publication_view(r) for r in db.execute("SELECT * FROM dr_publications WHERE chain_id=? ORDER BY rowid", (chain_id,))])


OPS = {
    "open_chain": _open_chain,
    "chain": _open_chain,
    "intake_report": _intake_report,
    "submit_report": _intake_report,
    "submit": _intake_report,
    "add_time_evidence": _add_time_evidence,
    "time_evidence": _add_time_evidence,
    "adjudicate_timeline": _adjudicate_timeline,
    "priority_order": _priority_order,
    "timeline_order": _priority_order,
    "mark_duplicate": _mark_duplicate,
    "add_attachment": _add_attachment,
    "sanitize_attachment": _sanitize_attachment,
    "issue_receipt": _issue_receipt,
    "receipt": _issue_receipt,
    "get_receipt": _get_receipt_op,
    "fetch_receipt": _get_receipt_op,
    "add_evidence": _add_evidence,
    "evidence": _add_evidence,
    "record_reproduction": _record_reproduction,
    "reproduction": _record_reproduction,
    "verify_reproduction": lambda db, p: _record_reproduction(db, p, force_pass=True),
    "add_contribution": _add_contribution,
    "contribution": _add_contribution,
    "grant_authorization": _grant_authorization,
    "authorize": _grant_authorization,
    "withdraw_authorization": lambda db, p: _authorization_transition(db, p, "withdrawn", "withdrawn"),
    "restore_authorization": lambda db, p: _authorization_transition(db, p, "restored", "authorized"),
    "propose_agreement": _propose_agreement,
    "choose_scheme": _propose_agreement,
    "create_agreement": _propose_agreement,
    "select_scheme": _propose_agreement,
    "sign_agreement": _sign_agreement,
    "sign": _sign_agreement,
    "allocate_reward": _allocate_reward,
    "execute_agreement": _allocate_reward,
    "reserve_reward": _allocate_reward,
    "withhold_tax": _withhold_tax,
    "withhold": _withhold_tax,
    "remit_tax": _remit_tax,
    "tax_receipt": _remit_tax,
    "pay_allocation": _pay_allocation,
    "pay": _pay_allocation,
    "record_payment": _pay_allocation,
    "bank_payment": _pay_allocation,
    "bank_transfer": _pay_allocation,
    "confirm_payment": _confirm_payment,
    "settle_payment": _confirm_payment,
    "bounce_payment": _bounce_payment,
    "return_payment": _bounce_payment,
    "reissue_payment": _reissue_payment,
    "clawback_payment": _clawback_allocation,
    "refund_reward": _clawback_allocation,
    "return_paid_reward": _clawback_allocation,
    "record_fix": _record_fix,
    "deploy_fix": _record_fix,
    "verify_fix": _verify_fix,
    "rollback_fix": _rollback_fix,
    "redeploy_fix": _redeploy_fix,
    "issue_notice": _issue_notice,
    "notify_customer": _issue_notice,
    "customer_notice": _issue_notice,
    "deliver_notice": _deliver_notice,
    "record_delivery": _deliver_notice,
    "schedule_publication": _schedule_publication,
    "schedule_publish": _schedule_publication,
    "record_researcher_voice": _record_voice,
    "approve_publication": _record_voice,
    "researcher_voice": _record_voice,
    "extend_publication": _extend_publication,
    "extend_deadline": _extend_publication,
    "publish_publication": _publish_publication,
    "publish": _publish_publication,
    "state": _state,
    "protocol_state": _state,
    "rights_view": lambda db, p: rights_view(db, p["chain_id"]),
}


def _jsonable(value: Any) -> Any:
    """Convert Python-only values (notably bytes) into audit-safe JSON values."""
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return {
                "__binary_attachment__": True,
                "sha256": hashlib.sha256(bytes(value)).hexdigest(),
                "length": len(value),
            }
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _normalize_payload(payload: Any) -> Any:
    if not isinstance(payload, dict):
        return payload
    # Mutate the caller's dict so audit_run's later evidence record sees the
    # same JSON-safe payload that the handler processed.
    cleaned = _jsonable(payload)
    payload.clear()
    payload.update(cleaned)
    alias_groups = {
        "chain_id": ("chain", "exploit_chain_id", "vulnerability_chain_id"),
        "report_id": ("report", "submission_id"),
        "agreement_id": ("agreement", "scheme_id", "contract_id"),
        "allocation_id": ("allocation", "payout_id"),
        "payment_id": ("payment", "bank_payment_id", "transfer_id"),
        "researcher": ("author", "researcher_id", "reporter"),
        "contribution_id": ("contribution",),
        "authorization_id": ("authorization", "consent_id", "mandate_id"),
        "reproduction_id": ("reproduction", "verification_id"),
        "fix_id": ("fix", "patch_id", "remediation_id"),
        "notice_id": ("notice", "advisory_id", "customer_notice_id"),
        "delivery_id": ("delivery",),
        "publication_id": ("publication", "disclosure_id", "note_id"),
        "evidence_id": ("evidence",),
        "attachment_id": ("attachment",),
        "receipt_id": ("receipt",),
        "voice_id": ("statement_id",),
    }
    for canonical, aliases in alias_groups.items():
        if payload.get(canonical) is None:
            for alias in aliases:
                if payload.get(alias) is not None:
                    payload[canonical] = payload[alias]
                    break
    return payload


@audit_run(SUBSYSTEM)
def run(db, payload: Mapping[str, Any]):
    ensure_schema(db)
    payload = _normalize_payload(payload)
    if not isinstance(payload, Mapping):
        return _blocked("payload_must_be_object")
    op = str(payload.get("op", "")).strip()
    handler = OPS.get(op)
    if handler is None:
        return _blocked("unknown_op", op=op)
    return handler(db, payload)


def _provisional_offer(db, p: Mapping[str, Any]):
    offer_id = _first(p, "offer_id", "id")
    report_id = p.get("report_id")
    unit = p.get("unit")
    if not offer_id or not report_id or unit is None:
        return _blocked("offer_id_report_id_unit_required")
    return legacy_provisional_offer(db, offer_id, report_id, unit)


OPS["provisional_offer"] = _provisional_offer
OPS["create_provisional_offer"] = _provisional_offer


def _calculate_reward_op(db, p: Mapping[str, Any]):
    result = calculate_reward(
        base_amount=p.get("base_amount"), amount=p.get("amount"),
        offer_id=p.get("offer_id"), db=db,
        severity=p.get("severity"), unit=p.get("unit"),
        scope=p.get("scope", "full_chain"), scope_bps=p.get("scope_bps"),
        reproduced_scope_bps=p.get("reproduced_scope_bps"),
        prior_public_overlap_bps=p.get("prior_public_overlap_bps"),
        public_overlap_bps=p.get("public_overlap_bps"),
        existing_public_bps=p.get("existing_public_bps"),
        prior_public_materials=p.get("prior_public_materials"),
        contract_tier=p.get("contract_tier", "standard"), tier=p.get("tier"),
        tier_bps=p.get("tier_bps"), contract_multiplier=p.get("contract_multiplier"),
        scheme=p.get("scheme", "limited_internal"),
    )
    return result


OPS["calculate_reward"] = _calculate_reward_op
OPS["assess_reward"] = _calculate_reward_op
OPS["quote_reward"] = _calculate_reward_op
OPS["reward_quote"] = _calculate_reward_op

# A broad alias vocabulary keeps the replayable op API close to the nouns used
# in coordinated-disclosure specifications.
OPS.update({
    "create_chain": _open_chain,
    "register_chain": _open_chain,
    "identify_chain": _open_chain,
    "submit_security_report": _intake_report,
    "submit_finding": _intake_report,
    "add_report": _intake_report,
    "record_time_evidence": _add_time_evidence,
    "verify_timeline": _adjudicate_timeline,
    "adjudicate_priority": _adjudicate_timeline,
    "quarantine_attachment": _add_attachment,
    "create_receipt": _issue_receipt,
    "record_evidence": _add_evidence,
    "add_reproduction": _record_reproduction,
    "record_reproduction_attempt": _record_reproduction,
    "verify_exploit": lambda db, p: _record_reproduction(db, p, force_pass=True),
    "record_contribution": _add_contribution,
    "register_contribution": _add_contribution,
    "add_contributor": _add_contribution,
    "add_author": _add_contribution,
    "sign_authorization": _grant_authorization,
    "grant_authorization": _grant_authorization,
    "grant_consent": _grant_authorization,
    "grant_license": _propose_agreement,
    "select_license": _propose_agreement,
    "withdraw_consent": lambda db, p: _authorization_transition(db, p, "withdrawn", "withdrawn"),
    "restore_consent": lambda db, p: _authorization_transition(db, p, "restored", "authorized"),
    "choose_plan": _propose_agreement,
    "select_plan": _propose_agreement,
    "create_settlement": _propose_agreement,
    "propose_settlement": _propose_agreement,
    "sign_plan": _sign_agreement,
    "sign_settlement": _sign_agreement,
    "split_reward": _allocate_reward,
    "allocate": _allocate_reward,
    "reserve": _allocate_reward,
    "record_bank_payment": _pay_allocation,
    "pay_reward": _pay_allocation,
    "pay_researcher": _pay_allocation,
    "record_bank_transfer": _pay_allocation,
    "send_bank_payment": lambda db, p: _pay_allocation(db, {**p, "confirmed": p.get("confirmed", False)}),
    "mark_payment_paid": _confirm_payment,
    "dishonor_payment": _bounce_payment,
    "payment_bounced": _bounce_payment,
    "reissue": _reissue_payment,
    "record_patch": _record_fix,
    "verify_patch": _verify_fix,
    "rollback_patch": _rollback_fix,
    "redeploy_patch": _redeploy_fix,
    "issue_customer_notice": _issue_notice,
    "create_notice": _issue_notice,
    "send_notice": _deliver_notice,
    "record_notice_delivery": _deliver_notice,
    "schedule_disclosure": _schedule_publication,
    "schedule_release": _schedule_publication,
    "record_statement": _record_voice,
    "approve_statement": _record_voice,
    "extend_deadline": _extend_publication,
    "extend_publication_date": _extend_publication,
    "release": _publish_publication,
    "publish_note": _publish_publication,
})


def call(db, op: str, payload: Optional[Mapping[str, Any]] = None, **kwargs: Any):
    data = dict(payload or {})
    data.update(kwargs)
    data["op"] = op
    return run(db, data)


def submit_report(db, report_id: Optional[str] = None, researcher: Optional[str] = None,
                  fingerprint: Optional[str] = None, severity: int = 0, **kwargs: Any):
    payload = kwargs.pop("payload", None)
    data = dict(payload or {})
    data.update({k: v for k, v in {
        "report_id": report_id, "researcher": researcher,
        "fingerprint": fingerprint, "severity": severity,
    }.items() if v is not None})
    data.update(kwargs)
    data["op"] = "intake_report"
    return run(db, data)


def provisional_offer(db, offer_id: Optional[str] = None, report_id: Optional[str] = None,
                      unit: Optional[int] = None, **kwargs: Any):
    data = dict(kwargs.pop("payload", None) or {})
    data.update({k: v for k, v in {
        "offer_id": offer_id, "report_id": report_id, "unit": unit,
    }.items() if v is not None})
    data.update(kwargs)
    data["op"] = "provisional_offer"
    return run(db, data)


def reward_amount(severity: Optional[int] = None, unit: Optional[int] = None, **kwargs: Any):
    """Convenience wrapper returning the full reward calculation."""
    return calculate_reward(severity=severity, unit=unit, **kwargs)


def protocol_state(db, chain_id: str):
    return _state(db, {"chain_id": chain_id})


def rights_view(db, chain_id: str) -> Dict[str, Any]:
    """Return several payment/rights vesting and chain-wide buyout state."""
    agreement = db.execute(
        "SELECT * FROM dr_agreements WHERE chain_id=? "
        "ORDER BY CASE status WHEN 'completed' THEN 0 WHEN 'payment_exception' THEN 1 ELSE 2 END, rowid DESC LIMIT 1",
        (chain_id,)).fetchone()
    if not agreement:
        return {"chain_id": chain_id, "agreement": None, "rights_state": "no_agreement"}
    agreement = _agreement_row(db, agreement["agreement_id"])
    allocations = [dict(r) for r in db.execute(
        "SELECT allocation_id,researcher,status,gross_amount,net_amount,rights_vested,"
        "current_payment_id,tax_receipt_id FROM dr_allocations WHERE agreement_id=? ORDER BY researcher",
        (agreement["agreement_id"],))]
    all_paid = bool(allocations) and all(a["status"] == "paid" for a in allocations)
    return {
        "chain_id": chain_id,
        "agreement_id": agreement["agreement_id"],
        "scheme": agreement["scheme"],
        "platform_right": _load(agreement["terms"], {}).get("platform_right"),
        "exclusive_full_chain": agreement["scheme"] == "buyout_exclusive",
        "all_paid": all_paid,
        "buyout_complete": agreement["scheme"] == "buyout_exclusive"
        and agreement["rights_state"] == "exclusive_buyout_complete",
        "rights_state": agreement["rights_state"],
        "researchers": {
            a["researcher"]: {
                "allocation_id": a["allocation_id"],
                "status": a["status"],
                "rights_vested": bool(a["rights_vested"]),
                "net_amount": a["net_amount"],
                "payment_id": a["current_payment_id"],
                "tax_receipt_id": a["tax_receipt_id"],
            } for a in allocations
        },
    }


def get_receipt(db, receipt_id: str) -> Optional[Dict[str, Any]]:
    row = db.execute("SELECT * FROM dr_receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
    if not row:
        return None
    result = dict(row)
    result["safe_payload"] = _load(result["safe_payload"], {})
    return result


def replay(path: str, modules: Optional[Mapping[str, Any]] = None):
    """Replay routing and disclosure decisions into an in-memory database."""
    import sys
    replay_modules = {
        "disclosure_reward": sys.modules[__name__],
        "registry": _registry,
        "route": _route,
        "drain": _drain,
    }
    if modules:
        replay_modules.update(modules)
    return replay_store(str(path), replay_modules)


def dispatch(db, payload: Mapping[str, Any]):
    return run(db, payload)


# Generate keyword wrappers for the common operation vocabulary.  Explicit
# wrappers above remain available with their simpler positional arguments.
for _op_name in list(OPS):
    def _wrapper(db, payload: Optional[Mapping[str, Any]] = None, _op: str = _op_name, **kwargs: Any):
        data = dict(payload or {})
        data.update(kwargs)
        data["op"] = _op
        return run(db, data)
    _wrapper.__name__ = _op_name
    globals().setdefault(_op_name, _wrapper)


class DisclosureProtocol:
    """Small object-oriented facade for callers that prefer a board handle."""

    def __init__(self, db):
        self.db = db

    def call(self, op: str, payload: Optional[Mapping[str, Any]] = None, **kwargs: Any):
        return call(self.db, op, payload, **kwargs)

    def __getattr__(self, name: str):
        if name in OPS:
            def method(payload: Optional[Mapping[str, Any]] = None, **kwargs: Any):
                return call(self.db, name, payload, **kwargs)
            return method
        raise AttributeError(name)


# Marker removed after adding the public API.

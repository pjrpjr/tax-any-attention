"""Sender Identity & Domain Reputation Organ (Swallowed Verify-AnyTruth Core).

Evaluates inbound sender identity via:
  1. Strict RFC 5321 / anti-homoglyph sender_id validation (rejects control chars,
     zero-width invisibles, and >254-char identifiers) + `+tag` alias canonicalization
     for forfeit-strike inheritance (blocks `bot+1@spam`, `bot+2@spam` strike evasion).
  2. Sovereign Allowlist Bypass (recipient explicitly whitelisted sender/domain -> 0.0).
  3. Ledger Forfeit-Strike Escalation (repeat caught spammers pay 2^strikes multiplier).
  4. Live DNS-over-HTTPS (Cloudflare DoH) MX / SPF / DMARC posture verification:
     - Detects RFC 7505 Null MX (`0 .`) and reject-only SPF (`v=spf1 -all`) as
       `non_sending_null_mx` (2.0x spoof surcharge — closes Gen-1 `example.com` false positive).
     - Enforces RFC 7489 DMARC `pct >= 50` for `strict_auth` (rejects `p=reject; pct=0` bypass).
     - Gracefully degrades noisy/failing DoH feeds to `unverified_offline` with SHA-256 provenance.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from .canonical import canonical_sha256, utc_now_iso
from .congestion import CongestionPolicy

MOZILLA_CLOUDFLARE_DOH_URL = "https://mozilla.cloudflare-dns.com/dns-query"
CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query"
GOOGLE_DOH_URL = "https://dns.google/resolve"
ALIDNS_DOH_URL = "https://dns.alidns.com/resolve"
DOH_RESOLVERS = (MOZILLA_CLOUDFLARE_DOH_URL, CLOUDFLARE_DOH_URL, GOOGLE_DOH_URL, ALIDNS_DOH_URL)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_FORBIDDEN_SENDER_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_TXT_QUOTED_CHUNK_RE = re.compile(r'"([^"]*)"')
_NULL_MX_RE = re.compile(r"^\s*0\s+\.\s*$")
_REJECT_ONLY_SPF_RE = re.compile(r"^v=spf1\s+-all\s*$", re.IGNORECASE)


def validate_and_normalize_sender_id(raw_sender_id: Any) -> str:
    """Validate and normalize sender_id, rejecting control chars, zero-width spoofs, and >254 chars."""
    if not isinstance(raw_sender_id, str):
        raise ValueError("sender_id must be a string")
    if _FORBIDDEN_SENDER_CHARS_RE.search(raw_sender_id):
        raise ValueError("sender_id contains forbidden control or zero-width Unicode characters")
    norm = raw_sender_id.strip().lower()
    if not norm:
        raise ValueError("sender_id must be non-empty")
    if len(norm) > 254:
        raise ValueError("sender_id exceeds RFC 5321 max length of 254 characters")
    if any(ch.isspace() for ch in norm):
        raise ValueError("sender_id must not contain internal whitespace")
    return norm


def canonical_strike_identity(sender_id: str) -> str:
    """Collapse email `+tag` sub-address aliases (`bot+42@evil.com` -> `bot@evil.com`) for strike tracking."""
    norm = sender_id.strip().lower()
    if "@" not in norm:
        return norm
    local, domain = norm.rsplit("@", 1)
    base_local = local.split("+", 1)[0]
    if base_local:
        return f"{base_local}@{domain}"
    return norm


def extract_sender_domain(sender_id: str) -> str:
    """Extract normalized lowercase domain from an email-like or domain sender identifier."""
    s = sender_id.strip().lower()
    if "@" in s:
        s = s.rsplit("@", 1)[1].strip()
    s = s.rstrip(".")
    return s if _DOMAIN_RE.match(s) else ""


def _normalize_txt_rdata(raw_data: str) -> str:
    """Reassemble multi-segment quoted DNS TXT strings cleanly."""
    s = raw_data.strip()
    chunks = _TXT_QUOTED_CHUNK_RE.findall(s)
    if chunks:
        return "".join(chunks).strip()
    return s.strip('"').strip()


@dataclass(frozen=True)
class DomainAuthPosture:
    """Verifiable DNS-over-HTTPS authentication posture for a sender domain."""

    domain: str
    has_mx: bool
    has_spf: bool
    dmarc_policy: str  # "reject" | "quarantine" | "none" | "missing"
    posture_tier: str  # "strict_auth" | "partial_auth" | "non_sending_null_mx" | "unauthenticated" | "unverified_offline"
    mx_records: tuple[str, ...]
    spf_record: str
    dmarc_record: str
    probed_at_utc: str
    attestation_sha256: str
    is_null_mx: bool = False
    dmarc_pct: int = 100
    probe_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "has_mx": self.has_mx,
            "is_null_mx": self.is_null_mx,
            "has_spf": self.has_spf,
            "dmarc_policy": self.dmarc_policy,
            "dmarc_pct": self.dmarc_pct,
            "posture_tier": self.posture_tier,
            "mx_records": list(self.mx_records),
            "spf_record": self.spf_record,
            "dmarc_record": self.dmarc_record,
            "probed_at_utc": self.probed_at_utc,
            "probe_error": self.probe_error,
            "attestation_sha256": self.attestation_sha256,
        }


def classify_dns_auth_records(
    *,
    domain: str,
    mx_records: list[str] | tuple[str, ...],
    txt_records: list[str] | tuple[str, ...],
    dmarc_records: list[str] | tuple[str, ...],
    probed_at_utc: str | None = None,
) -> DomainAuthPosture:
    """Deterministically classify MX / SPF / DMARC records per RFC 7208, RFC 7489, and RFC 7505."""
    norm = domain.strip().lower().rstrip(".")
    ts = probed_at_utc or utc_now_iso()

    cleaned_mx = tuple(str(r).strip() for r in mx_records if str(r).strip())
    is_null_mx = bool(cleaned_mx) and all(_NULL_MX_RE.match(r) for r in cleaned_mx)
    active_mx = tuple(r for r in cleaned_mx if not _NULL_MX_RE.match(r))
    has_mx = len(active_mx) > 0

    cleaned_txt = [_normalize_txt_rdata(str(r)) for r in txt_records]
    cleaned_dmarc = [_normalize_txt_rdata(str(r)) for r in dmarc_records]

    spf_rec = next((r for r in cleaned_txt if r.lower().startswith("v=spf1")), "")
    dmarc_rec = next((r for r in cleaned_dmarc if r.lower().startswith("v=dmarc1")), "")

    is_reject_only_spf = bool(spf_rec and _REJECT_ONLY_SPF_RE.match(spf_rec.strip()))
    has_spf = bool(spf_rec) and not is_reject_only_spf

    dmarc_policy = "missing"
    dmarc_pct = 100
    if dmarc_rec:
        m = re.search(r"(?:^|[;\s])p\s*=\s*(reject|quarantine|none)\b", dmarc_rec, re.IGNORECASE)
        dmarc_policy = m.group(1).lower() if m else "none"
        m_pct = re.search(r"(?:^|[;\s])pct\s*=\s*(\d{1,3})\b", dmarc_rec, re.IGNORECASE)
        if m_pct:
            dmarc_pct = min(100, max(0, int(m_pct.group(1))))

    if is_null_mx or is_reject_only_spf:
        tier = "non_sending_null_mx"
    elif has_mx and has_spf and dmarc_policy in {"reject", "quarantine"} and dmarc_pct >= 50:
        tier = "strict_auth"
    elif has_mx and (has_spf or dmarc_policy != "missing"):
        tier = "partial_auth"
    else:
        tier = "unauthenticated"

    body = {
        "domain": norm,
        "has_mx": has_mx,
        "is_null_mx": is_null_mx,
        "has_spf": has_spf,
        "dmarc_policy": dmarc_policy,
        "dmarc_pct": dmarc_pct,
        "posture_tier": tier,
        "mx_records": list(cleaned_mx),
        "spf_record": spf_rec,
        "dmarc_record": dmarc_rec,
        "probed_at_utc": ts,
        "probe_error": "",
    }
    return DomainAuthPosture(
        domain=norm,
        has_mx=has_mx,
        is_null_mx=is_null_mx,
        has_spf=has_spf,
        dmarc_policy=dmarc_policy,
        dmarc_pct=dmarc_pct,
        posture_tier=tier,
        mx_records=cleaned_mx,
        spf_record=spf_rec,
        dmarc_record=dmarc_rec,
        probed_at_utc=ts,
        probe_error="",
        attestation_sha256=canonical_sha256(body),
    )


def _query_doh_records(name: str, rrtype: str, timeout_s: float = 8.0) -> list[str]:
    """Query DNS records via multi-resolver DoH failover (Mozilla-Cloudflare -> Cloudflare -> Google -> AliDNS)."""
    last_exc: Exception | None = None
    for resolver_url in DOH_RESOLVERS:
        url = f"{resolver_url}?{urllib_parse.urlencode({'name': name, 'type': rrtype})}"
        req = urllib_request.Request(
            url,
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "Tax-AnyAttention/0.2 (WISH-V3-10)",
                "Connection": "close",
            },
        )
        try:
            with urllib_request.urlopen(req, timeout=timeout_s) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("DoH response is not a JSON object")
            rcode = int(payload.get("Status", 0))
            if rcode not in {0, 3}:  # 0=NOERROR, 3=NXDOMAIN
                raise RuntimeError(f"DoH resolver returned DNS error RCODE={rcode}")
            answers = payload.get("Answer") or []
            records: list[str] = []
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                data = str(ans.get("data", "")).strip()
                if data:
                    records.append(data)
            return records
        except (urllib_error.URLError, TimeoutError, ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
            last_exc = exc
            continue
    assert last_exc is not None
    raise last_exc


def probe_domain_auth_live(domain: str, timeout_s: float = 8.0) -> DomainAuthPosture:
    """Perform resilient live read-only Cloudflare DoH lookup of MX, SPF, and DMARC records."""
    norm = domain.strip().lower().rstrip(".")
    probed_at = utc_now_iso()
    if not _DOMAIN_RE.match(norm):
        return classify_dns_auth_records(
            domain=norm,
            mx_records=[],
            txt_records=[],
            dmarc_records=[],
            probed_at_utc=probed_at,
        )

    try:
        mx_recs = _query_doh_records(norm, "MX", timeout_s=timeout_s)
        txt_recs = _query_doh_records(norm, "TXT", timeout_s=timeout_s)
        dmarc_recs = _query_doh_records(f"_dmarc.{norm}", "TXT", timeout_s=timeout_s)
    except (urllib_error.URLError, TimeoutError, ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        err_str = f"doh_probe_failed: {type(exc).__name__}: {exc}"
        body = {
            "domain": norm,
            "has_mx": False,
            "is_null_mx": False,
            "has_spf": False,
            "dmarc_policy": "missing",
            "dmarc_pct": 0,
            "posture_tier": "unverified_offline",
            "mx_records": [],
            "spf_record": "",
            "dmarc_record": "",
            "probed_at_utc": probed_at,
            "probe_error": err_str,
        }
        return DomainAuthPosture(
            domain=norm,
            has_mx=False,
            is_null_mx=False,
            has_spf=False,
            dmarc_policy="missing",
            dmarc_pct=0,
            posture_tier="unverified_offline",
            mx_records=(),
            spf_record="",
            dmarc_record="",
            probed_at_utc=probed_at,
            probe_error=err_str,
            attestation_sha256=canonical_sha256(body),
        )

    return classify_dns_auth_records(
        domain=norm,
        mx_records=mx_recs,
        txt_records=txt_recs,
        dmarc_records=dmarc_recs,
        probed_at_utc=probed_at,
    )


@dataclass(frozen=True)
class ReputationAssessment:
    """Computed sender reputation multiplier & audit reason."""

    sender_id: str
    sender_domain: str
    is_allowlisted: bool
    forfeit_strikes: int
    valuable_history: int
    reputation_multiplier: float
    reason: str
    domain_posture: DomainAuthPosture | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sender_id": self.sender_id,
            "sender_domain": self.sender_domain,
            "is_allowlisted": self.is_allowlisted,
            "forfeit_strikes": self.forfeit_strikes,
            "valuable_history": self.valuable_history,
            "reputation_multiplier": self.reputation_multiplier,
            "reason": self.reason,
            "domain_posture": self.domain_posture.to_dict() if self.domain_posture else None,
        }


def evaluate_sender_reputation(
    *,
    policy: CongestionPolicy,
    sender_id: str,
    forfeit_strikes: int = 0,
    valuable_history: int = 0,
    domain_posture: DomainAuthPosture | None = None,
) -> ReputationAssessment:
    """Compute exact postage multiplier from allowlist, forfeit-strike ledger history, and DNS auth.

    Design invariants:
      - Allowlisted sender/domain -> 0.0 (explicit sovereign bypass).
      - Repeat forfeit strikes -> 2^min(strikes, 10) exponential penalty.
      - RFC 7505 Null-MX / `v=spf1 -all` non-sending domain -> 2.0x spoof surcharge!
      - Unauthenticated domain -> 1.25x surcharge; strict_auth -> 1.0x (never free for cold strangers).
    """
    norm_sender = sender_id.strip().lower()
    domain = extract_sender_domain(norm_sender)

    if norm_sender in policy.allowlist_senders or (domain and domain in policy.allowlist_domains):
        return ReputationAssessment(
            sender_id=norm_sender,
            sender_domain=domain,
            is_allowlisted=True,
            forfeit_strikes=forfeit_strikes,
            valuable_history=valuable_history,
            reputation_multiplier=0.0,
            reason="sovereign_allowlist_bypass",
            domain_posture=domain_posture,
        )

    strike_mult = float(2 ** min(max(0, forfeit_strikes), 10))
    auth_mult = 1.0
    reason_parts = ["cold_sender_standard"]

    if forfeit_strikes > 0:
        reason_parts = [f"forfeit_strike_escalation_x{int(strike_mult)}"]

    if domain_posture is not None:
        if domain_posture.posture_tier == "non_sending_null_mx":
            auth_mult = 2.0
            reason_parts.append("non_sending_null_mx_spoof_surcharge_x2.0")
        elif domain_posture.posture_tier == "unauthenticated":
            auth_mult = 1.25
            reason_parts.append("unauthenticated_domain_surcharge_x1.25")
        elif domain_posture.posture_tier == "strict_auth":
            reason_parts.append("strict_dmarc_spf_verified")
        else:
            reason_parts.append(f"dns_posture_{domain_posture.posture_tier}")

    return ReputationAssessment(
        sender_id=norm_sender,
        sender_domain=domain,
        is_allowlisted=False,
        forfeit_strikes=forfeit_strikes,
        valuable_history=valuable_history,
        reputation_multiplier=round(strike_mult * auth_mult, 6),
        reason="+".join(reason_parts),
        domain_posture=domain_posture,
    )

"""Live Zero-Dependency HTTP 402 Attention Gate Server (`ThreadingHTTPServer`).

Exposes the Emperor Shell & machine-readable discovery interfaces:
  - POST /v3/attention/gate            (HTTP 402 challenge or HTTP 200 admission)
  - GET  /v3/attention/quote           (Read-only live dynamic postage & honesty preview)
  - POST /v3/attention/adjudicate      (Ed25519-authenticated 1-click refund/forfeit)
  - POST /v3/attention/sla-sweep       (SLA timeout auto-refund sweep)
  - POST /v3/attention/verify-receipt  (Cryptographic receipt verification)
  - GET  /v3/attention/ledger/audit    (Full hash-chain + double-entry conservation audit)
  - GET  /.well-known/x402.json        (Machine-readable x402 v2 payment-gate discovery)
  - GET  /openapi.json                 (OpenAPI 3.1.0 contract)
  - POST /mcp                          (MCP JSON-RPC 2.0 agent tool endpoint)
  - GET  /health                       (Server health & gate public key)
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any, Callable
from urllib import parse as urllib_parse

from .canonical import utc_now_unix
from .gate import AttentionGate, GateResponse
from .proofs import decode_x_payment_header
from .protocol import (
    build_openapi_spec,
    build_x402_discovery_document,
    handle_mcp_jsonrpc,
    preview_registered_quote,
)

MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB anti-DoS cap


def create_http_server(
    gate: AttentionGate,
    host: str = "127.0.0.1",
    port: int = 0,
    clock_fn: Callable[[], int] = utc_now_unix,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer bound to the given AttentionGate instance.

    Security invariant: wall-clock timestamps ALWAYS come from the server-side `clock_fn`,
    never from untrusted HTTP request bodies (eliminates client clock-spoofing attacks).
    """

    class AttentionGateHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep stdout clean for deterministic CLI/test runs

        def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Tax-AnyAttention-Protocol", "WISH-V3-10/v1")
            self.send_header("X-Gate-Public-Key", gate.gate_keypair.public_key_hex)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_gate_response(self, resp: GateResponse) -> None:
            self._send_json(resp.http_status, resp.body, resp.headers)

        def _read_json_body(self) -> tuple[dict[str, Any] | None, str | None]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "invalid_content_length"
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                return None, f"payload_too_large_max_{MAX_REQUEST_BODY_BYTES}"
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
                return None, f"malformed_json: {type(exc).__name__}: {exc}"
            if not isinstance(parsed, dict):
                return None, "json_body_must_be_object"
            return parsed, None

        def do_GET(self) -> None:  # noqa: N802
            parsed_url = urllib_parse.urlparse(self.path)
            path = parsed_url.path
            query = urllib_parse.parse_qs(parsed_url.query)

            if path == "/health":
                audit = gate.ledger.audit_integrity()
                self._send_json(
                    200,
                    {
                        "status": "ok" if audit.ok else "degraded",
                        "wish_id": "WISH-V3-10",
                        "codename": "Tax-AnyAttention",
                        "gate_key_id": gate.gate_keypair.key_id,
                        "gate_public_key_hex": gate.gate_keypair.public_key_hex,
                        "events_sealed": audit.events_checked,
                        "chain_tip_hash": audit.chain_tip_hash,
                    },
                )
                return

            if path == "/.well-known/x402.json":
                self._send_json(200, build_x402_discovery_document(gate))
                return

            if path == "/openapi.json":
                self._send_json(200, build_openapi_spec(gate))
                return

            if path == "/v3/attention/quote":
                recipient_id = query.get("recipient_id", [""])[0]
                sender_id = query.get("sender_id", [None])[0]
                if not recipient_id:
                    self._send_json(400, {"error": "recipient_id query parameter is required"})
                    return
                status, payload = preview_registered_quote(
                    gate,
                    recipient_id=recipient_id,
                    sender_id=sender_id,
                    now_unix=int(clock_fn()),
                )
                self._send_json(status, payload)
                return

            if path == "/v3/attention/ledger/audit":
                audit = gate.ledger.audit_integrity()
                resp: dict[str, Any] = {"audit": audit.to_dict()}
                recipient_id = query.get("recipient_id", [None])[0]
                if recipient_id:
                    resp["recipient_attestation"] = gate.ledger.get_recipient_attestation(recipient_id)
                self._send_json(200 if audit.ok else 500, resp)
                return

            self._send_json(404, {"error": f"not_found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed_url = urllib_parse.urlparse(self.path)
            path = parsed_url.path
            body, err = self._read_json_body()
            if err is not None or body is None:
                self._send_json(400, {"error": err or "invalid_body"})
                return

            if path == "/v3/attention/gate":
                proof = body.get("postage_receipt_proof")
                if proof is None:
                    hdr_payment = self.headers.get("X-PAYMENT") or self.headers.get("PAYMENT-SIGNATURE")
                    if hdr_payment:
                        try:
                            proof = decode_x_payment_header(hdr_payment)
                        except Exception as exc:
                            self._send_json(
                                400,
                                {
                                    "error": f"invalid_x_payment_header: {exc}",
                                    "admission_verdict": "REJECTED_MALFORMED_PAYMENT_HEADER",
                                    "refund_or_forfeit_settlement_hash": None,
                                },
                            )
                            return

                resp = gate.evaluate_gate(
                    recipient_policy=body.get("recipient_policy", {}),
                    sender_payload=body.get("sender_payload", {}),
                    postage_receipt_proof=proof,
                    hashcash_stamp=body.get("hashcash_stamp"),
                    now_unix=int(clock_fn()),
                )
                self._send_gate_response(resp)
                return

            if path == "/v3/attention/adjudicate":
                resp = gate.adjudicate(
                    body,
                    now_unix=int(clock_fn()),
                )
                self._send_gate_response(resp)
                return

            if path == "/v3/attention/sla-sweep":
                recipient_id = body.get("recipient_id")
                receipts = gate.ledger.sweep_expired_sla(
                    recipient_id=str(recipient_id) if recipient_id else None,
                    now_unix=int(clock_fn()),
                )
                self._send_json(
                    200,
                    {
                        "swept_count": len(receipts),
                        "auto_refund_receipts": receipts,
                    },
                )
                return

            if path == "/v3/attention/verify-receipt":
                receipt = body.get("receipt", body)
                resp = gate.verify_receipt(receipt)
                self._send_gate_response(resp)
                return

            if path == "/mcp":
                rpc_resp = handle_mcp_jsonrpc(gate, body, now_unix=int(clock_fn()))
                self._send_json(200, rpc_resp)
                return

            self._send_json(404, {"error": f"not_found: {path}"})

    return ThreadingHTTPServer((host, port), AttentionGateHandler)

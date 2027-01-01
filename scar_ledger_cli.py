"""Local CLI for verifying Genesis SCAR or appending a device-signed event."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from scar_ledger import ScarLedger


def main() -> int:
    parser = argparse.ArgumentParser(description="Genesis SCAR ledger operations")
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="read-only verification of the ledger")
    verify.add_argument("--events-dir", required=True)

    append = sub.add_parser("append-signed", help="verify a device signature and append its event")
    append.add_argument("--events-dir", required=True)
    append.add_argument("--event", required=True)
    append.add_argument("--signature", required=True)
    append.add_argument("--allowed-signers", required=True)
    append.add_argument("--identity", required=True)
    append.add_argument("--namespace", default="scar")

    args = parser.parse_args()
    ledger = ScarLedger.load_from_dir(args.events_dir, require_genesis=True)

    if args.command == "verify":
        ledger.verify_disk()
        latest = ledger.latest()
        if latest is None:
            raise RuntimeError("persistent Genesis ledger has no root event")
        print(json.dumps({
            "status": "PASS",
            "event_count": len(ledger),
            "head_seq": latest.seq,
            "head_kind": latest.kind,
            "head_actor": latest.actor,
            "head_ts": latest.ts,
            "head_prev": latest.prev,
            "head_hash": latest.event_hash,
            "genesis_hash": ledger._events[0].event_hash,
        }, sort_keys=True))
        return 0

    event = ScarLedger(events_dir=args.events_dir, require_genesis=True).append_signed_event(
        args.event, args.signature, args.allowed_signers, args.identity, args.namespace
    )
    verified = ScarLedger.load_from_dir(args.events_dir, require_genesis=True)
    verified.verify_disk()
    print(json.dumps({
        "status": "APPENDED_AND_VERIFIED",
        "seq": event.seq,
        "prev": event.prev,
        "event_hash": event.event_hash,
        "source_event_sha256": event.payload["source_event_sha256"],
        "ledger_event_count": len(verified),
        "head_seq": verified.latest().seq if verified.latest() else None,
        "head_kind": verified.latest().kind if verified.latest() else None,
        "head_actor": verified.latest().actor if verified.latest() else None,
        "head_ts": verified.latest().ts if verified.latest() else None,
        "head_prev": verified.latest().prev if verified.latest() else None,
        "head_hash": verified.latest().event_hash if verified.latest() else None,
        "accounting_status": event.payload["accounting_status"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

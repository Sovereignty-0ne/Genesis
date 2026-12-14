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
    ledger = ScarLedger.load_from_dir(args.events_dir)

    if args.command == "verify":
        ledger.verify_disk()
        latest = ledger.latest()
        print(json.dumps({
            "status": "PASS",
            "event_count": len(ledger),
            "head_seq": latest.seq if latest else None,
            "head_hash": latest.event_hash if latest else None,
        }, sort_keys=True))
        return 0

    event = ScarLedger(events_dir=args.events_dir).append_signed_event(
        args.event, args.signature, args.allowed_signers, args.identity, args.namespace
    )
    verified = ScarLedger.load_from_dir(args.events_dir)
    verified.verify_disk()
    print(json.dumps({
        "status": "APPENDED_AND_VERIFIED",
        "seq": event.seq,
        "prev": event.prev,
        "event_hash": event.event_hash,
        "source_event_sha256": event.payload["source_event_sha256"],
        "ledger_event_count": len(verified),
        "head_hash": verified.latest().event_hash if verified.latest() else None,
        "accounting_status": event.payload["accounting_status"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Adversarial tests for SCAR integrity, durability, and signed ingestion."""
import base64
import hashlib
import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from scar_ledger import (
    ScarLedger, ChainBreak, SignatureVerificationError,
    event_hash, legacy_genesis_event_hash, legacy_sha3_fallback_event_hash,
    SEED_DIGEST, GENESIS_PREV,
)
from scar_ledger_cli import main as scar_ledger_main


def make_genesis(path: Path):
    payload = {
        "repo": "AppelJr/Genesis",
        "seed": "sovereignty-one:genesis:origin-layer:v0",
        "seed_digest": SEED_DIGEST,
        "modules": ["scar-ledger", "task-envelope", "decide-route"],
    }
    body = {
        "seq": 0,
        "ts": "2026-10-19T19:14:00Z",
        "kind": "genesis.created",
        "actor": "human",
        "payload": payload,
        "prev": GENESIS_PREV,
    }
    body["event_hash"] = legacy_genesis_event_hash(
        body["prev"], body["seq"], body["ts"], body["kind"], body["actor"], body["payload"]
    )
    path.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
    return body


def test_seed_digest_matches_audit():
    assert SEED_DIGEST == "11f6ee3af76fd96e05b6ef3b786395e37c288c26f22f6bc7c4dfd4f693a5ad6a"

def test_checked_in_genesis_ledger_verifies_end_to_end():
    events_dir = Path(__file__).parent / "scar-ledger" / "events"
    ledger = ScarLedger.load_from_dir(events_dir)
    ledger.verify_disk()
    assert len(ledger) == 3
    assert ledger._events[0].event_hash == "76522a846a3611d712ef4990b57cb2ec9baf238313f3fa07fe54305076077764"
    assert len(ledger._events[0].event_hash) == 64
    assert ledger.latest() is not None
    assert ledger.latest().seq == 2
    assert ledger.latest().event_hash == "8f5838c47b192c9bcef175e3003ba8a648aabc1c70f5fcf48f40c68085dd302e8ed29ebb8f7b85b3aa6e6788cd7b91dd72a9eb3c7b1ae59fb1206b0f1178743c"
    assert len(ledger.latest().event_hash) == 128
    assert ledger.latest().hash_algorithm == "sha3-512-FALLBACK"



def test_legacy_sha3_fallback_profile_is_sequence_two_only():
    with pytest.raises(ValueError, match="sequence-2"):
        legacy_sha3_fallback_event_hash(
            GENESIS_PREV, 3, "2026-12-31T21:15:00Z", "identity.challenge", "ai-ara", {}
        )


def test_checked_in_fallback_event_provisional_digest_is_bound_to_body():
    events_dir = Path(__file__).parent / "scar-ledger" / "events"
    ledger = ScarLedger.load_from_dir(events_dir)
    event = ledger.latest()
    assert event is not None
    body = {
        "seq": event.seq, "ts": event.ts, "kind": event.kind, "actor": event.actor,
        "payload": event.payload, "prev": event.prev,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert event.provisional_sha256 == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_checked_in_fallback_event_rejects_tampered_provisional_digest():
    events_dir = Path(__file__).parent / "scar-ledger" / "events"
    event_path = events_dir / "00000002.json"
    data = json.loads(event_path.read_text(encoding="utf-8"))
    data["provisional_sha256"] = "0" * 64
    with pytest.raises(ChainBreak, match="provisional SHA-256 metadata mismatch"):
        ScarLedger._event_from_data(
            data,
            expected_seq=2,
            expected_prev=data["prev"],
            label="00000002.json",
        )


def test_new_event_hash_is_blake3_512():
    digest = event_hash(GENESIS_PREV, 0, "2026-10-19T00:00:00Z", "test", "actor", {"k": 1})
    assert len(digest) == 128
    assert digest == event_hash(GENESIS_PREV, 0, "2026-10-19T00:00:00Z", "test", "actor", {"k": 1})


def test_legacy_genesis_hash_is_sha256_and_sequence_zero_only():
    digest = legacy_genesis_event_hash(
        GENESIS_PREV, 0, "2026-10-19T19:14:00Z", "genesis.created", "human", {}
    )
    assert len(digest) == 64
    with pytest.raises(ValueError, match="sequence-zero"):
        legacy_genesis_event_hash(GENESIS_PREV, 1, "t", "x", "a", {})



def test_append_and_verify():
    led = ScarLedger()
    ev = led.append("test", "actor", {"k": 1}, "2026-10-19T00:00:00Z")
    assert ev.seq == 0
    assert ev.prev == GENESIS_PREV
    led.verify()


def test_metadata_tamper_detected():
    led = ScarLedger()
    led.append("test", "actor", {"k": 1}, "2026-10-19T00:00:00Z")
    from scar_ledger import ScarEvent
    bad = ScarEvent(0, "2026-10-19T00:00:00Z", "test", "TAMPERED",
                    {"k": 1}, GENESIS_PREV, led._events[0].event_hash)
    led._events[0] = bad
    with pytest.raises(ChainBreak, match="hash mismatch"):
        led.verify()


def test_payload_tamper_detected():
    led = ScarLedger()
    led.append("test", "actor", {"k": 1}, "2026-10-19T00:00:00Z")
    from scar_ledger import ScarEvent
    bad = ScarEvent(0, "2026-10-19T00:00:00Z", "test", "actor",
                    {"k": 999}, GENESIS_PREV, led._events[0].event_hash)
    led._events[0] = bad
    with pytest.raises(ChainBreak):
        led.verify()


def test_durable_append_and_reload(tmp_path: Path):
    led = ScarLedger(events_dir=tmp_path)
    first = led.append("test", "actor", {"k": 1}, "2026-10-19T00:00:00Z")
    assert first.seq == 0
    reloaded = ScarLedger.load_from_dir(tmp_path)
    assert len(reloaded) == 1
    reloaded.verify_disk()
    assert reloaded.latest().event_hash == first.event_hash


def test_genesis_root_is_sequence_zero_and_never_overwritten(tmp_path: Path):
    root_path = tmp_path / "genesis-event.json"
    root = make_genesis(root_path)
    events_dir = tmp_path / "events"
    ledger = ScarLedger(events_dir=events_dir)
    assert len(ledger) == 0
    first = ledger.append("PROVIDER_INVOCATION", "Derek Appel", {"evidence": "test"},
                          "2026-12-11T14:03:00Z")
    assert first.seq == 1
    assert first.prev == root["event_hash"]
    assert json.loads(root_path.read_text())["event_hash"] == root["event_hash"]
    assert (events_dir / "00000001.json").exists()
    loaded = ScarLedger.load_from_dir(events_dir)
    assert len(loaded) == 2
    assert loaded.latest().event_hash == first.event_hash


def test_fresh_instance_rehydrates_before_append(tmp_path: Path):
    first = ScarLedger(events_dir=tmp_path)
    first_event = first.append("first", "actor", {"n": 1}, "2026-10-19T00:00:00Z")
    second = ScarLedger(events_dir=tmp_path).append(
        "second", "actor", {"n": 2}, "2026-10-19T00:01:00Z"
    )
    assert second.seq == 1
    assert second.prev == first_event.event_hash
    assert len(ScarLedger.load_from_dir(tmp_path)) == 2


def test_persistent_load_requires_genesis_root(tmp_path: Path):
    events_dir = tmp_path / "events"
    events_dir.mkdir()
    with pytest.raises(ChainBreak, match="persistent Genesis root missing"):
        ScarLedger.load_from_dir(events_dir, require_genesis=True)
    assert list(events_dir.iterdir()) == []


def test_reopen_preserves_head_and_next_sequence(tmp_path: Path):
    root_path = tmp_path / "genesis-event.json"
    root = make_genesis(root_path)
    events_dir = tmp_path / "events"

    first_session = ScarLedger.load_from_dir(events_dir, require_genesis=True)
    assert first_session.latest() is not None
    assert first_session.latest().seq == 0
    assert first_session.latest().event_hash == root["event_hash"]

    first = first_session.append(
        "session.started", "human", {"session": "one"}, "2026-12-30T12:00:00Z"
    )
    reopened = ScarLedger.load_from_dir(events_dir, require_genesis=True)
    assert reopened.latest().seq == 1
    assert reopened.latest().event_hash == first.event_hash

    second = ScarLedger(events_dir=events_dir, require_genesis=True).append(
        "session.started", "human", {"session": "two"}, "2026-12-30T12:01:00Z"
    )
    assert second.seq == 2
    assert second.prev == first.event_hash

    final = ScarLedger.load_from_dir(events_dir, require_genesis=True)
    assert final.latest().seq == 2
    assert final.latest().event_hash == second.event_hash
    assert len(final) == 3


def test_cli_verify_reports_persistent_head(tmp_path: Path, monkeypatch, capsys):
    root_path = tmp_path / "genesis-event.json"
    make_genesis(root_path)
    events_dir = tmp_path / "events"
    event = ScarLedger.load_from_dir(events_dir, require_genesis=True).append(
        "session.started", "human", {"session": "cli"}, "2026-12-30T12:02:00Z"
    )
    monkeypatch.setattr(
        sys, "argv", ["scar_ledger_cli.py", "verify", "--events-dir", str(events_dir)]
    )
    assert scar_ledger_main() == 0
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "PASS"
    assert output["head_seq"] == event.seq
    assert output["head_hash"] == event.event_hash
    assert output["head_prev"] == event.prev
    assert output["genesis_hash"] == json.loads(root_path.read_text())["event_hash"]


def test_tampered_disk_chain_blocks_append(tmp_path: Path):
    led = ScarLedger(events_dir=tmp_path)
    led.append("first", "actor", {"n": 1}, "2026-10-19T00:00:00Z")
    path = tmp_path / "00000000.json"
    data = json.loads(path.read_text())
    data["payload"]["n"] = 99
    path.write_text(json.dumps(data))
    with pytest.raises(ChainBreak, match="hash mismatch"):
        ScarLedger(events_dir=tmp_path).append("second", "actor", {}, "2026-10-19T00:01:00Z")
    assert not (tmp_path / "00000001.json").exists()


def test_sequence_gap_blocks_load_and_append(tmp_path: Path):
    (tmp_path / "00000001.json").write_text("{}")
    with pytest.raises(ChainBreak, match="sequence gap"):
        ScarLedger.load_from_dir(tmp_path)
    with pytest.raises(ChainBreak):
        ScarLedger(events_dir=tmp_path).append("x", "actor", {}, "t")


def test_existing_target_is_never_overwritten(tmp_path: Path):
    led = ScarLedger(events_dir=tmp_path)
    led.append("first", "actor", {}, "t1")
    original = (tmp_path / "00000000.json").read_bytes()
    with pytest.raises(FileExistsError):
        led._publish_exclusive(tmp_path / "00000000.json", b"replacement")
    assert (tmp_path / "00000000.json").read_bytes() == original


def test_concurrent_durable_appends_are_sequenced(tmp_path: Path):
    def append_one(n: int):
        return ScarLedger(events_dir=tmp_path).append(
            "concurrent", "actor", {"n": n}, f"2026-10-19T00:00:{n:02d}Z"
        )
    with ThreadPoolExecutor(max_workers=4) as pool:
        events = list(pool.map(append_one, range(4)))
    loaded = ScarLedger.load_from_dir(tmp_path)
    assert len(loaded) == 4
    assert sorted(ev.seq for ev in events) == [0, 1, 2, 3]
    loaded.verify_disk()


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen unavailable")
def test_signed_event_ingestion_verifies_preserves_and_deduplicates(tmp_path: Path):
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    public_key = key.with_suffix(".pub").read_text().strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f'Derek namespaces="scar" {public_key}\n')

    event_raw = """{
  "event_type": "PROVIDER_INVOCATION",
  "actor": "Derek Appel",
  "timestamp": "2026-12-11T14:03:00Z",
  "provider": "xai",
  "model_id": "grok-4",
  "input_tokens": 0,
  "output_tokens": 0,
  "retry_count": 0,
  "correction_tokens": 0,
  "evidence_ref": "device-scar-001",
  "status": "PENDING_MEASUREMENT"
}
""".encode("utf-8")
    event_path = tmp_path / "event.json"
    event_path.write_bytes(event_raw)
    signature_path = tmp_path / "event.json.sig"
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "scar", str(event_path)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    ledger_dir = tmp_path / "ledger"
    ledger = ScarLedger(events_dir=ledger_dir)
    ev = ledger.append_signed_event(event_path, signature_path, allowed, "Derek")
    assert ev.seq == 0
    assert ev.kind == "PROVIDER_INVOCATION"
    assert ev.actor == "Derek Appel"
    assert ev.payload["source_event_sha256"] == hashlib.sha256(event_raw).hexdigest()
    assert base64.b64decode(ev.payload["source_event_raw_base64"]) == event_raw
    assert ev.payload["signature_verification"] == "PASS"
    assert ev.payload["accounting_status"] == "PENDING_MEASUREMENT"
    with pytest.raises(ChainBreak, match="duplicate signed source event"):
        ScarLedger(events_dir=ledger_dir).append_signed_event(event_path, signature_path, allowed, "Derek")
    reloaded = ScarLedger.load_from_dir(ledger_dir)
    assert reloaded.latest().event_hash == ev.event_hash


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen unavailable")
def test_invalid_signature_is_rejected_without_append(tmp_path: Path):
    key = tmp_path / "id_ed25519"
    wrong_key = tmp_path / "wrong"
    for path in (key, wrong_key):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    public_key = key.with_suffix(".pub").read_text().strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f'Derek namespaces="scar" {public_key}\n')
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps({
        "event_type": "PROVIDER_INVOCATION",
        "actor": "Derek Appel",
        "timestamp": "2026-12-11T14:03:00Z",
    }))
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(wrong_key), "-n", "scar", str(event_path)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ledger_dir = tmp_path / "ledger"
    with pytest.raises(SignatureVerificationError):
        ScarLedger(events_dir=ledger_dir).append_signed_event(
            event_path, event_path.with_suffix(".json.sig"), allowed, "Derek"
        )
    assert list(ledger_dir.glob("*.json")) == []

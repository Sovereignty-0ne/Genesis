"""Adversarial tests for SCAR integrity, durability, and signed ingestion."""
import base64
import hashlib
import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from scar_ledger import (
    ScarLedger, ChainBreak, SignatureVerificationError,
    event_hash, SEED_DIGEST, GENESIS_PREV,
)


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
    body["event_hash"] = event_hash(
        body["prev"], body["seq"], body["ts"], body["kind"], body["actor"], body["payload"]
    )
    path.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
    return body


def test_seed_digest_matches_audit():
    assert SEED_DIGEST == "11f6ee3af76fd96e05b6ef3b786395e37c288c26f22f6bc7c4dfd4f693a5ad6a"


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

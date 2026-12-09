"""Tests for frozen TaskEnvelope v3 — BLAKE3-512 integrity, ML-DSA-87 signer binding."""
import base64
import pytest

from task_envelope import HASH_ALGORITHM, SCHEMA_VERSION, SIGNATURE_ALGORITHM, TaskEnvelope


def _make(**kw):
    base = dict(
        envelope_id="e1",
        ts="2026-10-19T00:00:00Z",
        actor="human",
        intent="run",
        target="branch",
        constraints={"approval_id": "a"},
        parent_hash="0" * 128,
    )
    base.update(kw)
    return TaskEnvelope(**base)


def test_digest_stable():
    e = _make()
    assert e.digest() == e.digest()
    assert len(e.digest()) == 128


def test_frozen_rejects_mutation():
    e = _make()
    with pytest.raises(Exception):
        e.intent = "changed"  # type: ignore[misc]


def test_missing_envelope_id_raises():
    with pytest.raises(ValueError):
        _make(envelope_id="")


def test_bad_parent_hash_raises():
    with pytest.raises(ValueError):
        _make(parent_hash="short")


def test_digest_covers_parent_hash():
    e1 = _make(parent_hash="0" * 128)
    e2 = _make(parent_hash="1" * 128)
    assert e1.digest() != e2.digest()


def test_v3_digest_excludes_signature_to_avoid_circularity():
    unsigned = _make(approval_id="approval-1")
    signed = unsigned.signed(lambda digest_bytes: b"owner-signature")
    assert signed.digest() == unsigned.digest()
    assert signed.to_dict()["schema_version"] == SCHEMA_VERSION
    assert signed.to_dict()["hash_algorithm"] == HASH_ALGORITHM
    assert signed.to_dict()["signature_algorithm"] == SIGNATURE_ALGORITHM
    assert signed.to_dict()["digest"] == unsigned.digest()
    assert signed.signature_b64 == base64.b64encode(b"owner-signature").decode("ascii")


def test_signer_receives_exact_64_byte_blake3_512_digest():
    seen = []
    envelope = _make(approval_id="approval-1")

    def signer(payload):
        seen.append(payload)
        return b"signature"

    envelope.signed(signer)
    assert seen == [bytes.fromhex(envelope.digest())]
    assert len(seen[0]) == 64


def test_signer_must_return_nonempty_bytes():
    with pytest.raises(ValueError, match="non-empty signature"):
        _make().signed(lambda _payload: b"")

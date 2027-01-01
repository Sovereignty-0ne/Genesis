"""Tests for frozen TaskEnvelope — digest is integrity, not authorization."""
import pytest
from task_envelope import TaskEnvelope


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

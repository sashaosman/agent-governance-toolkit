import json

import pytest

from agent_governance import AuditLog, Gateway

from test_engine import ctx, make_engine


def make_log() -> AuditLog:
    log = AuditLog()
    gateway = Gateway(make_engine(), log)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    gateway.call(ctx(resource="db/customers/456"))
    return log


def test_from_json_round_trip(tmp_path):
    log = make_log()
    path = tmp_path / "audit.json"
    log.export_json(str(path))
    loaded = AuditLog.from_json(str(path))
    assert loaded.records() == log.records()
    assert loaded.verify_chain()
    assert loaded.summary() == log.summary()


def test_from_json_rejects_a_tampered_export(tmp_path):
    log = make_log()
    path = tmp_path / "audit.json"
    log.export_json(str(path))
    rows = json.loads(path.read_text(encoding="utf-8"))
    rows[0]["caller_id"] = "mallory"
    path.write_text(json.dumps(rows), encoding="utf-8")
    with pytest.raises(ValueError):
        AuditLog.from_json(str(path))


def test_from_json_empty_export(tmp_path):
    path = tmp_path / "empty.json"
    AuditLog().export_json(str(path))
    assert AuditLog.from_json(str(path)).records() == []

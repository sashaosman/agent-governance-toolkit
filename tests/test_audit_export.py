import json

from agent_governance import AuditLog
from agent_governance.audit import AuditRecord

from test_engine import ctx, make_engine


def make_log() -> AuditLog:
    from agent_governance import Gateway

    log = AuditLog()
    gateway = Gateway(make_engine(), log)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    gateway.call(ctx(resource="db/customers/456"))
    return log


def test_export_round_trips_back_into_records(tmp_path):
    log = make_log()
    path = tmp_path / "audit.json"
    assert log.export_json(str(path)) == 2
    rows = json.loads(path.read_text(encoding="utf-8"))
    rebuilt = [AuditRecord(**row) for row in rows]
    assert rebuilt == log.records()
    assert rebuilt[0].record_hash == log.records()[0].record_hash


def test_export_filtered_slice(tmp_path):
    log = make_log()
    path = tmp_path / "blocked.json"
    assert log.export_json(str(path), records=log.blocked()) == len(log.blocked())


def test_export_empty_log(tmp_path):
    path = tmp_path / "empty.json"
    assert AuditLog().export_json(str(path)) == 0
    assert json.loads(path.read_text(encoding="utf-8")) == []

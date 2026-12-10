from agent_governance import AuditLog, Gateway

from test_engine import ctx, make_engine


def make_log() -> AuditLog:
    log = AuditLog()
    gateway = Gateway(make_engine(), log)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    gateway.call(ctx(resource="db/customers/456"))
    try:
        gateway.call(ctx(purpose="billing"))
    except Exception:
        pass
    return log


def test_summary_counts_total_and_decisions():
    summary = make_log().summary()
    assert summary["total"] == 3
    assert sum(summary["by_decision"].values()) == 3
    assert summary["by_decision"].get("allow", 0) >= 1


def test_summary_by_rule_adds_up():
    summary = make_log().summary()
    assert sum(summary["by_rule"].values()) == summary["total"]
    assert all(isinstance(k, str) and k for k in summary["by_rule"])


def test_empty_log_summary():
    assert AuditLog().summary() == {"total": 0, "by_decision": {}, "by_rule": {}}

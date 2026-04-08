"""
test_compliance_framework.py
Tests for FCA compliance framework: audit trails, lineage tracking, retention enforcement.
"""

import pytest
from datetime import datetime, timedelta

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from compliance_framework import (
    AuditEvent,
    AuditEventType,
    AuditStatus,
    AuditTrailManager,
    DataLineageTracker,
    DataRetentionPolicy,
    RetentionEnforcer,
    RetentionDecision,
    SuspiciousRuleType,
)


# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def audit_manager():
    return AuditTrailManager()


@pytest.fixture
def lineage_tracker():
    return DataLineageTracker()


@pytest.fixture
def retention_enforcer():
    return RetentionEnforcer()


@pytest.fixture
def sample_policy():
    return DataRetentionPolicy(
        policy_name="FCA_7YR_POLICY",
        asset_type="TRANSACTION",
        zone="GOLD",
        retention_days=365,
        archive_after_days=1825,
        delete_after_days=2555,
        legal_hold=False,
    )


@pytest.fixture
def read_event():
    return AuditEvent(
        event_type="READ",
        user_id="user_alice",
        resource_path="/gold/transactions/2026",
        timestamp=datetime.utcnow().isoformat(),
        status="SUCCESS",
    )


@pytest.fixture
def write_event():
    return AuditEvent(
        event_type="WRITE",
        user_id="user_bob",
        resource_path="/silver/positions/2026",
        timestamp=datetime.utcnow().isoformat(),
        status="SUCCESS",
        before_value='{"balance": 1000}',
        after_value='{"balance": 1500}',
    )


# ─── AuditEvent Tests ────────────────────────────────────────────────────────

class TestAuditEvent:
    def test_valid_read_event_creates_successfully(self, read_event):
        assert read_event.event_type == "READ"
        assert read_event.user_id == "user_alice"
        assert len(read_event.event_id) > 0

    def test_invalid_event_type_raises(self):
        with pytest.raises(ValueError, match="event_type"):
            AuditEvent(
                event_type="HACK",
                user_id="u1",
                resource_path="/path",
                timestamp=datetime.utcnow().isoformat(),
                status="SUCCESS",
            )

    def test_invalid_status_raises(self):
        with pytest.raises(ValueError, match="status"):
            AuditEvent(
                event_type="READ",
                user_id="u1",
                resource_path="/path",
                timestamp=datetime.utcnow().isoformat(),
                status="UNKNOWN",
            )

    def test_event_with_before_after_values(self, write_event):
        assert write_event.before_value is not None
        assert write_event.after_value is not None


# ─── AuditTrailManager Tests ─────────────────────────────────────────────────

class TestAuditTrailManager:
    def test_log_and_retrieve_by_resource_path(self, audit_manager, read_event):
        audit_manager.log_event(read_event)
        from_ts = (datetime.utcnow() - timedelta(hours=1)).isoformat()
        to_ts = (datetime.utcnow() + timedelta(hours=1)).isoformat()
        events = audit_manager.get_events("/gold/transactions/2026", from_ts, to_ts)
        assert len(events) == 1
        assert events[0].user_id == "user_alice"

    def test_retrieve_excludes_different_resource(self, audit_manager, read_event):
        audit_manager.log_event(read_event)
        from_ts = (datetime.utcnow() - timedelta(hours=1)).isoformat()
        to_ts = (datetime.utcnow() + timedelta(hours=1)).isoformat()
        events = audit_manager.get_events("/gold/OTHER_PATH", from_ts, to_ts)
        assert len(events) == 0

    def test_retrieve_excludes_out_of_range_events(self, audit_manager):
        old_event = AuditEvent(
            event_type="READ",
            user_id="user_carol",
            resource_path="/gold/transactions/2020",
            timestamp="2020-01-01T00:00:00",
            status="SUCCESS",
        )
        audit_manager.log_event(old_event)
        from_ts = "2026-01-01T00:00:00"
        to_ts = "2026-12-31T23:59:59"
        events = audit_manager.get_events("/gold/transactions/2020", from_ts, to_ts)
        assert len(events) == 0

    def test_bulk_read_rule_triggers_alert(self, audit_manager):
        for i in range(12):
            event = AuditEvent(
                event_type="READ",
                user_id="user_suspicious",
                resource_path=f"/gold/transactions/{i}",
                timestamp=datetime.utcnow().isoformat(),
                status="SUCCESS",
            )
            audit_manager.log_event(event)
        rules = [{"rule_type": "BULK_READ", "threshold": 10}]
        alerts = audit_manager.detect_suspicious_activity(audit_manager._events, rules)
        assert len(alerts) >= 1
        assert any(a.user_id == "user_suspicious" for a in alerts)

    def test_repeated_failure_triggers_alert(self, audit_manager):
        for i in range(6):
            event = AuditEvent(
                event_type="READ",
                user_id="user_fail",
                resource_path="/secure/data",
                timestamp=datetime.utcnow().isoformat(),
                status="FAILURE",
            )
            audit_manager.log_event(event)
        rules = [{"rule_type": "REPEATED_FAILURE", "threshold": 5}]
        alerts = audit_manager.detect_suspicious_activity(audit_manager._events, rules)
        assert any(a.user_id == "user_fail" for a in alerts)

    def test_access_report_has_unique_users(self, audit_manager, read_event, write_event):
        audit_manager.log_event(read_event)
        audit_manager.log_event(write_event)
        from_ts = (datetime.utcnow() - timedelta(hours=1)).isoformat()
        to_ts = (datetime.utcnow() + timedelta(hours=1)).isoformat()
        report = audit_manager.generate_access_report(audit_manager._events, from_ts, to_ts)
        assert report["unique_users"] == 2
        assert report["total_events"] == 2

    def test_access_report_events_by_type(self, audit_manager, read_event, write_event):
        audit_manager.log_event(read_event)
        audit_manager.log_event(write_event)
        from_ts = (datetime.utcnow() - timedelta(hours=1)).isoformat()
        to_ts = (datetime.utcnow() + timedelta(hours=1)).isoformat()
        report = audit_manager.generate_access_report(audit_manager._events, from_ts, to_ts)
        assert "READ" in report["events_by_type"]
        assert "WRITE" in report["events_by_type"]


# ─── DataLineageTracker Tests ─────────────────────────────────────────────────

class TestDataLineageTracker:
    def test_record_transformation_and_retrieve_chain(self, lineage_tracker):
        lineage_tracker.record_transformation(
            source_asset="/raw/transactions",
            target_asset="/bronze/transactions",
            transformation_name="bronze_ingest",
            columns_mapped={"id": "transaction_id", "amt": "amount"},
            run_id="run_001",
        )
        chain = lineage_tracker.get_lineage_chain("/bronze/transactions")
        assert chain["asset"] == "/bronze/transactions"
        assert len(chain["upstream"]) == 1
        assert chain["upstream"][0]["asset"] == "/raw/transactions"

    def test_lineage_chain_includes_downstream(self, lineage_tracker):
        lineage_tracker.record_transformation(
            source_asset="/silver/positions",
            target_asset="/gold/positions_summary",
            transformation_name="gold_publish",
            columns_mapped={"pos_id": "position_id"},
            run_id="run_002",
        )
        chain = lineage_tracker.get_lineage_chain("/silver/positions")
        assert any(item["asset"] == "/gold/positions_summary" for item in chain["downstream"])

    def test_impact_analysis_includes_downstream_assets(self, lineage_tracker):
        lineage_tracker.record_transformation(
            source_asset="/silver/accounts",
            target_asset="/gold/account_summary",
            transformation_name="gold_aggregate",
            columns_mapped={"acc_id": "account_id"},
            run_id="run_003",
        )
        lineage_tracker.record_transformation(
            source_asset="/gold/account_summary",
            target_asset="/powerbi/account_report",
            transformation_name="powerbi_publish",
            columns_mapped={"account_id": "AccountID"},
            run_id="run_004",
        )
        impacted = lineage_tracker.impact_analysis("/silver/accounts")
        assert "/gold/account_summary" in impacted
        assert "/powerbi/account_report" in impacted

    def test_empty_lineage_returns_empty_chains(self, lineage_tracker):
        chain = lineage_tracker.get_lineage_chain("/unknown/asset")
        assert chain["upstream"] == []
        assert chain["downstream"] == []


# ─── RetentionEnforcer Tests ──────────────────────────────────────────────────

class TestRetentionEnforcer:
    def test_retain_when_within_days(self, retention_enforcer, sample_policy):
        asset = {
            "asset_path": "/gold/transactions/2026-01-01",
            "asset_type": "TRANSACTION",
            "zone": "GOLD",
            "created_date": datetime.utcnow().isoformat(),
        }
        decision = retention_enforcer.check_retention(asset, [sample_policy])
        assert decision == RetentionDecision.RETAIN

    def test_delete_when_age_exceeds_delete_threshold(self, retention_enforcer, sample_policy):
        old_date = (datetime.utcnow() - timedelta(days=2600)).isoformat()
        asset = {
            "asset_path": "/gold/old_transactions",
            "asset_type": "TRANSACTION",
            "zone": "GOLD",
            "created_date": old_date,
        }
        decision = retention_enforcer.check_retention(asset, [sample_policy])
        assert decision == RetentionDecision.DELETE

    def test_archive_when_age_exceeds_archive_threshold(self, retention_enforcer, sample_policy):
        archive_date = (datetime.utcnow() - timedelta(days=2000)).isoformat()
        asset = {
            "asset_path": "/gold/archive_transactions",
            "asset_type": "TRANSACTION",
            "zone": "GOLD",
            "created_date": archive_date,
        }
        decision = retention_enforcer.check_retention(asset, [sample_policy])
        assert decision == RetentionDecision.ARCHIVE

    def test_legal_hold_overrides_all(self, retention_enforcer):
        policy = DataRetentionPolicy(
            policy_name="LEGAL_HOLD_POLICY",
            asset_type="TRANSACTION",
            zone="GOLD",
            retention_days=0,
            archive_after_days=0,
            delete_after_days=0,
            legal_hold=True,
        )
        old_date = (datetime.utcnow() - timedelta(days=5000)).isoformat()
        asset = {
            "asset_path": "/gold/legal_hold_data",
            "asset_type": "TRANSACTION",
            "zone": "GOLD",
            "created_date": old_date,
        }
        decision = retention_enforcer.check_retention(asset, [policy])
        assert decision == RetentionDecision.LEGAL_HOLD

    def test_build_retention_manifest_batches_multiple_assets(self, retention_enforcer, sample_policy):
        assets = [
            {"asset_path": "/gold/t1", "asset_type": "TRANSACTION", "zone": "GOLD",
             "created_date": datetime.utcnow().isoformat()},
            {"asset_path": "/gold/t2", "asset_type": "TRANSACTION", "zone": "GOLD",
             "created_date": (datetime.utcnow() - timedelta(days=2600)).isoformat()},
        ]
        manifest = retention_enforcer.build_retention_manifest(assets, [sample_policy])
        assert "/gold/t1" in manifest
        assert "/gold/t2" in manifest
        assert manifest["/gold/t2"] == RetentionDecision.DELETE.value

    def test_storage_savings_positive_for_deletable(self, retention_enforcer, sample_policy):
        assets = [
            {"asset_path": "/gold/old1", "asset_type": "TRANSACTION", "zone": "GOLD",
             "created_date": (datetime.utcnow() - timedelta(days=2600)).isoformat()},
            {"asset_path": "/gold/old2", "asset_type": "TRANSACTION", "zone": "GOLD",
             "created_date": (datetime.utcnow() - timedelta(days=2600)).isoformat()},
        ]
        manifest = retention_enforcer.build_retention_manifest(assets, [sample_policy])
        savings = retention_enforcer.calculate_storage_savings(manifest, avg_size_gb_per_asset=10.0)
        assert savings > 0

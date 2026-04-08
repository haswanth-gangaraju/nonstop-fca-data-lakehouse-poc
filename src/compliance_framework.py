"""
compliance_framework.py
FCA Data Governance & Compliance Framework
Demonstrates: audit trail management, data lineage tracking, retention policy enforcement,
suspicious activity detection, and access reporting for regulated environments.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class AuditEventType(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    SCHEMA_CHANGE = "SCHEMA_CHANGE"
    ACCESS_GRANT = "ACCESS_GRANT"
    PIPELINE_RUN = "PIPELINE_RUN"


class AuditStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    PARTIAL = "PARTIAL"


class RetentionDecision(str, Enum):
    RETAIN = "RETAIN"
    ARCHIVE = "ARCHIVE"
    DELETE = "DELETE"
    LEGAL_HOLD = "LEGAL_HOLD"


class SuspiciousRuleType(str, Enum):
    BULK_READ = "BULK_READ"
    OFF_HOURS_ACCESS = "OFF_HOURS_ACCESS"
    REPEATED_FAILURE = "REPEATED_FAILURE"
    UNUSUAL_VOLUME = "UNUSUAL_VOLUME"


@dataclass
class AuditEvent:
    event_type: str
    user_id: str
    resource_path: str
    timestamp: str
    status: str
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    before_value: Optional[str] = None
    after_value: Optional[str] = None

    def __post_init__(self):
        valid_event_types = {e.value for e in AuditEventType}
        if self.event_type not in valid_event_types:
            raise ValueError(f"event_type must be one of {valid_event_types}, got '{self.event_type}'")
        valid_statuses = {s.value for s in AuditStatus}
        if self.status not in valid_statuses:
            raise ValueError(f"status must be one of {valid_statuses}, got '{self.status}'")


@dataclass
class DataRetentionPolicy:
    policy_name: str
    asset_type: str
    zone: str
    retention_days: int
    archive_after_days: int
    delete_after_days: int
    legal_hold: bool = False

    def __post_init__(self):
        if self.retention_days < 0:
            raise ValueError("retention_days must be non-negative")
        if self.archive_after_days < self.retention_days:
            raise ValueError("archive_after_days must be >= retention_days")
        if self.delete_after_days < self.archive_after_days:
            raise ValueError("delete_after_days must be >= archive_after_days")


@dataclass
class SuspiciousActivityAlert:
    alert_id: str
    rule_type: str
    user_id: str
    resource_path: str
    event_count: int
    triggered_at: str
    details: str


class AuditTrailManager:
    """
    Manages FCA-compliant audit trails: event logging, retrieval, suspicious activity detection,
    and access report generation.
    """

    def __init__(self):
        self._events: List[AuditEvent] = []

    def log_event(self, event: AuditEvent) -> None:
        """Store an audit event in the trail."""
        self._events.append(event)

    def get_events(
        self,
        resource_path: str,
        from_ts: str,
        to_ts: str,
    ) -> List[AuditEvent]:
        """
        Retrieve audit events for a specific resource path within a time range.
        from_ts and to_ts are ISO format datetime strings.
        """
        from_dt = datetime.fromisoformat(from_ts)
        to_dt = datetime.fromisoformat(to_ts)
        filtered = []
        for event in self._events:
            if event.resource_path != resource_path:
                continue
            try:
                event_dt = datetime.fromisoformat(event.timestamp)
            except (ValueError, TypeError):
                continue
            if from_dt <= event_dt <= to_dt:
                filtered.append(event)
        return filtered

    def detect_suspicious_activity(
        self,
        events: List[AuditEvent],
        rules: List[Dict[str, Any]],
    ) -> List[SuspiciousActivityAlert]:
        """
        Detect suspicious activity based on rule definitions.
        Rule types: BULK_READ (>threshold READ events by same user),
                    OFF_HOURS_ACCESS (events outside 07:00-19:00),
                    REPEATED_FAILURE (>threshold FAILURE events),
                    UNUSUAL_VOLUME (>threshold total events for a resource).
        Returns list of SuspiciousActivityAlert instances.
        """
        alerts = []
        for rule in rules:
            rule_type = rule.get("rule_type")
            threshold = rule.get("threshold", 10)
            triggered_at = datetime.utcnow().isoformat()

            if rule_type == SuspiciousRuleType.BULK_READ.value:
                from collections import Counter
                user_reads: Counter = Counter()
                for e in events:
                    if e.event_type == AuditEventType.READ.value:
                        user_reads[e.user_id] += 1
                for user, count in user_reads.items():
                    if count > threshold:
                        alerts.append(SuspiciousActivityAlert(
                            alert_id=str(uuid.uuid4()),
                            rule_type=rule_type,
                            user_id=user,
                            resource_path="multiple",
                            event_count=count,
                            triggered_at=triggered_at,
                            details=f"User {user} performed {count} READ events (threshold: {threshold})",
                        ))

            elif rule_type == SuspiciousRuleType.OFF_HOURS_ACCESS.value:
                off_hours_users: Dict[str, int] = {}
                for e in events:
                    try:
                        hour = datetime.fromisoformat(e.timestamp).hour
                        if hour < 7 or hour >= 19:
                            off_hours_users[e.user_id] = off_hours_users.get(e.user_id, 0) + 1
                    except (ValueError, TypeError):
                        pass
                for user, count in off_hours_users.items():
                    if count > threshold:
                        alerts.append(SuspiciousActivityAlert(
                            alert_id=str(uuid.uuid4()),
                            rule_type=rule_type,
                            user_id=user,
                            resource_path="multiple",
                            event_count=count,
                            triggered_at=triggered_at,
                            details=f"User {user} accessed data outside business hours {count} times",
                        ))

            elif rule_type == SuspiciousRuleType.REPEATED_FAILURE.value:
                from collections import Counter
                failure_counts: Counter = Counter()
                for e in events:
                    if e.status == AuditStatus.FAILURE.value:
                        failure_counts[e.user_id] += 1
                for user, count in failure_counts.items():
                    if count > threshold:
                        alerts.append(SuspiciousActivityAlert(
                            alert_id=str(uuid.uuid4()),
                            rule_type=rule_type,
                            user_id=user,
                            resource_path="multiple",
                            event_count=count,
                            triggered_at=triggered_at,
                            details=f"User {user} had {count} FAILURE events (threshold: {threshold})",
                        ))

            elif rule_type == SuspiciousRuleType.UNUSUAL_VOLUME.value:
                from collections import Counter
                resource_counts: Counter = Counter(e.resource_path for e in events)
                for resource, count in resource_counts.items():
                    if count > threshold:
                        alerts.append(SuspiciousActivityAlert(
                            alert_id=str(uuid.uuid4()),
                            rule_type=rule_type,
                            user_id="system",
                            resource_path=resource,
                            event_count=count,
                            triggered_at=triggered_at,
                            details=f"Resource {resource} accessed {count} times (threshold: {threshold})",
                        ))

        return alerts

    def generate_access_report(
        self,
        events: List[AuditEvent],
        from_ts: str,
        to_ts: str,
    ) -> Dict[str, Any]:
        """
        Generate an access report for a time period.
        Returns: {unique_users, total_events, events_by_type, top_accessed_resources}
        """
        from_dt = datetime.fromisoformat(from_ts)
        to_dt = datetime.fromisoformat(to_ts)

        in_range = []
        for e in events:
            try:
                if from_dt <= datetime.fromisoformat(e.timestamp) <= to_dt:
                    in_range.append(e)
            except (ValueError, TypeError):
                pass

        unique_users = len(set(e.user_id for e in in_range))
        total_events = len(in_range)

        events_by_type: Dict[str, int] = {}
        for e in in_range:
            events_by_type[e.event_type] = events_by_type.get(e.event_type, 0) + 1

        resource_counts: Dict[str, int] = {}
        for e in in_range:
            resource_counts[e.resource_path] = resource_counts.get(e.resource_path, 0) + 1
        top_accessed_resources = sorted(resource_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "unique_users": unique_users,
            "total_events": total_events,
            "events_by_type": events_by_type,
            "top_accessed_resources": [{"resource": r, "count": c} for r, c in top_accessed_resources],
        }


@dataclass
class LineageEdge:
    source_asset: str
    target_asset: str
    transformation_name: str
    columns_mapped: Dict[str, str]
    run_id: str
    recorded_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


class DataLineageTracker:
    """
    Tracks data lineage from source to consumption layer.
    Supports lineage chain retrieval and downstream impact analysis.
    """

    def __init__(self):
        self._edges: List[LineageEdge] = []

    def record_transformation(
        self,
        source_asset: str,
        target_asset: str,
        transformation_name: str,
        columns_mapped: Dict[str, str],
        run_id: str,
    ) -> None:
        """Record a lineage edge: source_asset -> target_asset via transformation."""
        edge = LineageEdge(
            source_asset=source_asset,
            target_asset=target_asset,
            transformation_name=transformation_name,
            columns_mapped=columns_mapped,
            run_id=run_id,
        )
        self._edges.append(edge)

    def get_lineage_chain(self, asset_path: str) -> Dict[str, Any]:
        """
        Get full upstream and downstream lineage chain for an asset.
        Returns: {asset, upstream: list of {asset, transformation}, downstream: list of {asset, transformation}}
        """
        upstream = []
        downstream = []

        def find_upstream(path: str, visited: set):
            for edge in self._edges:
                if edge.target_asset == path and edge.source_asset not in visited:
                    visited.add(edge.source_asset)
                    upstream.append({"asset": edge.source_asset, "transformation": edge.transformation_name})
                    find_upstream(edge.source_asset, visited)

        def find_downstream(path: str, visited: set):
            for edge in self._edges:
                if edge.source_asset == path and edge.target_asset not in visited:
                    visited.add(edge.target_asset)
                    downstream.append({"asset": edge.target_asset, "transformation": edge.transformation_name})
                    find_downstream(edge.target_asset, visited)

        find_upstream(asset_path, set())
        find_downstream(asset_path, set())

        return {
            "asset": asset_path,
            "upstream": upstream,
            "downstream": downstream,
        }

    def impact_analysis(self, asset_path: str) -> List[str]:
        """
        Return all downstream assets that would be affected by changes to asset_path.
        """
        chain = self.get_lineage_chain(asset_path)
        return [item["asset"] for item in chain["downstream"]]


class RetentionEnforcer:
    """
    Enforces data retention policies across regulated lakehouse assets.
    """

    def check_retention(
        self,
        asset_metadata: Dict[str, Any],
        policies: List[DataRetentionPolicy],
    ) -> RetentionDecision:
        """
        Determine the retention decision for a single asset based on its metadata and policies.
        asset_metadata must contain: asset_type, zone, created_date (ISO format).
        Returns RetentionDecision enum value.
        """
        asset_type = asset_metadata.get("asset_type", "")
        zone = asset_metadata.get("zone", "")
        created_date_str = asset_metadata.get("created_date", "")

        try:
            created_date = datetime.fromisoformat(created_date_str)
        except (ValueError, TypeError):
            return RetentionDecision.RETAIN

        today = datetime.utcnow()
        age_days = (today - created_date).days

        matching_policy = None
        for policy in policies:
            if policy.asset_type == asset_type and policy.zone == zone:
                matching_policy = policy
                break

        if matching_policy is None:
            return RetentionDecision.RETAIN

        if matching_policy.legal_hold:
            return RetentionDecision.LEGAL_HOLD

        if age_days >= matching_policy.delete_after_days:
            return RetentionDecision.DELETE

        if age_days >= matching_policy.archive_after_days:
            return RetentionDecision.ARCHIVE

        return RetentionDecision.RETAIN

    def build_retention_manifest(
        self,
        assets: List[Dict[str, Any]],
        policies: List[DataRetentionPolicy],
    ) -> Dict[str, str]:
        """
        Build a retention manifest for a batch of assets.
        Returns: {asset_path: RetentionDecision} for each asset.
        """
        manifest = {}
        for asset in assets:
            asset_path = asset.get("asset_path", str(uuid.uuid4()))
            decision = self.check_retention(asset, policies)
            manifest[asset_path] = decision.value
        return manifest

    def calculate_storage_savings(
        self,
        manifest: Dict[str, str],
        avg_size_gb_per_asset: float,
    ) -> float:
        """
        Estimate GB freed by ARCHIVE and DELETE decisions in the manifest.
        """
        deletable_actions = {RetentionDecision.DELETE.value, RetentionDecision.ARCHIVE.value}
        count = sum(1 for decision in manifest.values() if decision in deletable_actions)
        return round(count * avg_size_gb_per_asset, 4)

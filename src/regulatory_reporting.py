"""
regulatory_reporting.py
FCA Regulatory Reporting & Data Quality Scorecard
Demonstrates: regulatory report validation, tolerance-based comparisons,
submission readiness checks, and multi-dimension data quality scoring.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class ReportFrequency(str, Enum):
    DAILY = "DAILY"
    WEEKLY = "WEEKLY"
    MONTHLY = "MONTHLY"
    QUARTERLY = "QUARTERLY"


class ToleranceStatus(str, Enum):
    OK = "OK"
    WARNING = "WARNING"
    BREACH = "BREACH"


class QualityDimension(str, Enum):
    COMPLETENESS = "COMPLETENESS"
    ACCURACY = "ACCURACY"
    TIMELINESS = "TIMELINESS"
    CONSISTENCY = "CONSISTENCY"
    UNIQUENESS = "UNIQUENESS"


@dataclass
class RegulatoryReport:
    report_code: str
    report_name: str
    regulator: str
    frequency: str
    submission_deadline_days: int
    required_fields: List[str]
    tolerance_rules: Dict[str, Dict[str, Any]]

    def __post_init__(self):
        valid_frequencies = {f.value for f in ReportFrequency}
        if self.frequency not in valid_frequencies:
            raise ValueError(f"frequency must be one of {valid_frequencies}")
        if self.submission_deadline_days < 0:
            raise ValueError("submission_deadline_days must be non-negative")


class ReportValidator:
    """
    Validates regulatory report datasets:
    completeness, tolerance-based change detection, and submission readiness.
    """

    def validate_completeness(
        self,
        report: RegulatoryReport,
        records: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Check all required_fields are present and non-null across all records.
        Returns: {completeness_pct, missing_fields, row_count}
        """
        row_count = len(records)
        if row_count == 0:
            return {
                "completeness_pct": 0.0,
                "missing_fields": report.required_fields,
                "row_count": 0,
            }

        field_missing_counts: Dict[str, int] = {f: 0 for f in report.required_fields}

        for record in records:
            for req_field in report.required_fields:
                if record.get(req_field) is None:
                    field_missing_counts[req_field] += 1

        missing_fields = [f for f, count in field_missing_counts.items() if count > 0]
        total_checks = row_count * len(report.required_fields)
        total_missing = sum(field_missing_counts.values())
        completeness_pct = round((1 - total_missing / total_checks) * 100, 2) if total_checks > 0 else 100.0

        return {
            "completeness_pct": completeness_pct,
            "missing_fields": missing_fields,
            "row_count": row_count,
        }

    def validate_tolerances(
        self,
        report: RegulatoryReport,
        current_records: List[Dict[str, Any]],
        prior_records: List[Dict[str, Any]],
    ) -> Dict[str, str]:
        """
        Compare current vs prior period values within tolerance rules.
        Each rule: {type: PCT_CHANGE or ABS_CHANGE, threshold: float}
        Returns {field: BREACH/WARNING/OK} per field in tolerance_rules.
        """
        results = {}

        def aggregate_field(records, field_name):
            vals = [r.get(field_name) for r in records if r.get(field_name) is not None]
            if not vals:
                return None
            try:
                return sum(float(v) for v in vals)
            except (ValueError, TypeError):
                return None

        for field_name, rule in report.tolerance_rules.items():
            rule_type = rule.get("type", "PCT_CHANGE")
            threshold = rule.get("threshold", 0.1)
            warning_threshold = rule.get("warning_threshold", threshold * 0.7)

            current_val = aggregate_field(current_records, field_name)
            prior_val = aggregate_field(prior_records, field_name)

            if current_val is None or prior_val is None:
                results[field_name] = ToleranceStatus.WARNING.value
                continue

            if rule_type == "PCT_CHANGE":
                if prior_val == 0:
                    if current_val != 0:
                        results[field_name] = ToleranceStatus.BREACH.value
                    else:
                        results[field_name] = ToleranceStatus.OK.value
                    continue
                pct_change = abs((current_val - prior_val) / prior_val)
                if pct_change > threshold:
                    results[field_name] = ToleranceStatus.BREACH.value
                elif pct_change > warning_threshold:
                    results[field_name] = ToleranceStatus.WARNING.value
                else:
                    results[field_name] = ToleranceStatus.OK.value
            elif rule_type == "ABS_CHANGE":
                abs_change = abs(current_val - prior_val)
                if abs_change > threshold:
                    results[field_name] = ToleranceStatus.BREACH.value
                elif abs_change > warning_threshold:
                    results[field_name] = ToleranceStatus.WARNING.value
                else:
                    results[field_name] = ToleranceStatus.OK.value
            else:
                results[field_name] = ToleranceStatus.WARNING.value

        return results

    def check_submission_readiness(
        self,
        report: RegulatoryReport,
        validation_results: Dict[str, Any],
        submission_date: str,
    ) -> Dict[str, Any]:
        """
        Determine if the report is ready for regulatory submission.
        Blockers: completeness < 100%, any BREACH tolerances.
        Warnings: missing_fields, WARNING tolerances.
        Returns: {ready: bool, blockers: list, warnings: list, days_to_deadline: int}
        """
        try:
            sub_date = datetime.fromisoformat(submission_date).date()
            today = datetime.utcnow().date()
            days_to_deadline = (sub_date - today).days
        except (ValueError, TypeError):
            days_to_deadline = 0

        blockers = []
        warnings = []

        completeness_pct = validation_results.get("completeness_pct", 100.0)
        if completeness_pct < 100.0:
            blockers.append(f"Completeness below 100%: {completeness_pct}%")

        missing_fields = validation_results.get("missing_fields", [])
        if missing_fields:
            blockers.append(f"Required fields with missing data: {missing_fields}")

        tolerance_results = validation_results.get("tolerance_results", {})
        for field_name, status in tolerance_results.items():
            if status == ToleranceStatus.BREACH.value:
                blockers.append(f"Tolerance BREACH for field: {field_name}")
            elif status == ToleranceStatus.WARNING.value:
                warnings.append(f"Tolerance WARNING for field: {field_name}")

        if days_to_deadline < 0:
            blockers.append(f"Submission deadline passed {abs(days_to_deadline)} days ago")
        elif days_to_deadline <= 2:
            warnings.append(f"Submission deadline in {days_to_deadline} days")

        return {
            "ready": len(blockers) == 0,
            "blockers": blockers,
            "warnings": warnings,
            "days_to_deadline": days_to_deadline,
        }


class DataQualityScorecard:
    """
    Computes multi-dimension data quality scores (0-100) for FCA regulatory datasets.
    Dimensions: COMPLETENESS, ACCURACY, TIMELINESS, CONSISTENCY, UNIQUENESS.
    """

    def compute_dimension_score(
        self,
        records: List[Dict[str, Any]],
        dimension: str,
    ) -> float:
        """
        Compute a 0-100 quality score for the specified dimension.
        COMPLETENESS: fraction of non-null values across all fields.
        UNIQUENESS: fraction of unique records (by full hash).
        TIMELINESS: fraction of records within expected date range (1-7 days old).
        CONSISTENCY: fraction of records passing basic type consistency checks.
        ACCURACY: heuristic based on completeness + uniqueness average.
        """
        valid_dimensions = {d.value for d in QualityDimension}
        if dimension not in valid_dimensions:
            raise ValueError(f"dimension must be one of {valid_dimensions}")

        if not records:
            return 0.0

        n = len(records)

        if dimension == QualityDimension.COMPLETENESS.value:
            all_keys = set()
            for r in records:
                all_keys.update(r.keys())
            if not all_keys:
                return 100.0
            total_checks = n * len(all_keys)
            non_null = sum(1 for r in records for k in all_keys if r.get(k) is not None)
            return round((non_null / total_checks) * 100, 2)

        elif dimension == QualityDimension.UNIQUENESS.value:
            import hashlib
            hashes = set()
            for r in records:
                canonical = str(sorted(r.items()))
                hashes.add(hashlib.md5(canonical.encode()).hexdigest())
            return round((len(hashes) / n) * 100, 2)

        elif dimension == QualityDimension.TIMELINESS.value:
            now = datetime.utcnow()
            timely = 0
            for r in records:
                ts = r.get("_raw_load_ts") or r.get("_reporting_date") or r.get("created_at")
                if ts:
                    try:
                        record_time = datetime.fromisoformat(str(ts)[:19])
                        age_days = (now - record_time).days
                        if 0 <= age_days <= 7:
                            timely += 1
                    except (ValueError, TypeError):
                        pass
            return round((timely / n) * 100, 2)

        elif dimension == QualityDimension.CONSISTENCY.value:
            consistent = 0
            for r in records:
                is_consistent = True
                for val in r.values():
                    if isinstance(val, list) or isinstance(val, dict):
                        is_consistent = False
                        break
                if is_consistent:
                    consistent += 1
            return round((consistent / n) * 100, 2)

        elif dimension == QualityDimension.ACCURACY.value:
            comp = self.compute_dimension_score(records, QualityDimension.COMPLETENESS.value)
            uniq = self.compute_dimension_score(records, QualityDimension.UNIQUENESS.value)
            return round((comp + uniq) / 2, 2)

        return 0.0

    def build_scorecard(
        self,
        records: List[Dict[str, Any]],
        report_code: str,
        run_date: str,
    ) -> Dict[str, Any]:
        """
        Build a full DQ scorecard for all 5 dimensions.
        Returns: {report_code, run_date, dimensions: {dim: score}, overall_score}
        """
        dimensions = {}
        for dim in QualityDimension:
            dimensions[dim.value] = self.compute_dimension_score(records, dim.value)

        overall_score = round(sum(dimensions.values()) / len(dimensions), 2) if dimensions else 0.0

        return {
            "report_code": report_code,
            "run_date": run_date,
            "dimensions": dimensions,
            "overall_score": overall_score,
            "record_count": len(records),
        }

    def compare_to_baseline(
        self,
        current_scorecard: Dict[str, Any],
        baseline_scorecard: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Compare current scorecard to baseline.
        Returns: {improved_dimensions, degraded_dimensions, delta_per_dimension}
        """
        current_dims = current_scorecard.get("dimensions", {})
        baseline_dims = baseline_scorecard.get("dimensions", {})

        all_dims = set(current_dims.keys()) | set(baseline_dims.keys())
        improved = []
        degraded = []
        delta = {}

        for dim in all_dims:
            curr = current_dims.get(dim, 0.0)
            base = baseline_dims.get(dim, 0.0)
            diff = round(curr - base, 2)
            delta[dim] = diff
            if diff > 0:
                improved.append(dim)
            elif diff < 0:
                degraded.append(dim)

        return {
            "improved_dimensions": improved,
            "degraded_dimensions": degraded,
            "delta_per_dimension": delta,
        }

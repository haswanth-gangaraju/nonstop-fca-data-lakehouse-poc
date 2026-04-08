"""
lakehouse_pipeline.py
FCA-Regulated Azure Data Lakehouse — Medallion Pipeline (RAW/BRONZE/SILVER/GOLD)
Demonstrates: ingestion metadata, schema validation, data quality rules, PII masking,
deduplication, enrichment, and Gold publication for Power BI consumption.
"""

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class StorageZone(str, Enum):
    RAW = "RAW"
    BRONZE = "BRONZE"
    SILVER = "SILVER"
    GOLD = "GOLD"


class SourceType(str, Enum):
    SQL_SERVER = "SQL_SERVER"
    REST_API = "REST_API"
    CSV = "CSV"
    PARQUET = "PARQUET"
    DELTA = "DELTA"


class ExtractMode(str, Enum):
    FULL = "FULL"
    INCREMENTAL = "INCREMENTAL"
    CDC = "CDC"


class MaskStrategy(str, Enum):
    HASH = "HASH"
    REDACT = "REDACT"
    TOKENISE = "TOKENISE"


class KeepStrategy(str, Enum):
    FIRST = "FIRST"
    LAST = "LAST"
    HIGHEST_VERSION = "HIGHEST_VERSION"


@dataclass
class LakehouseZoneConfig:
    zone_name: str
    storage_account: str
    container: str
    path_prefix: str
    retention_days: int
    encryption_enabled: bool
    access_tier: str  # HOT / COOL / ARCHIVE

    def __post_init__(self):
        valid_zones = {z.value for z in StorageZone}
        if self.zone_name not in valid_zones:
            raise ValueError(f"zone_name must be one of {valid_zones}, got '{self.zone_name}'")
        if self.retention_days <= 0:
            raise ValueError("retention_days must be positive")
        valid_tiers = {"HOT", "COOL", "ARCHIVE"}
        if self.access_tier not in valid_tiers:
            raise ValueError(f"access_tier must be one of {valid_tiers}, got '{self.access_tier}'")


@dataclass
class DataIngestionConfig:
    source_name: str
    source_type: str
    connection_string_key: str
    extract_mode: str
    watermark_col: Optional[str] = None
    batch_size: int = 10000

    def __post_init__(self):
        valid_source_types = {s.value for s in SourceType}
        if self.source_type not in valid_source_types:
            raise ValueError(f"source_type must be one of {valid_source_types}")
        valid_extract_modes = {e.value for e in ExtractMode}
        if self.extract_mode not in valid_extract_modes:
            raise ValueError(f"extract_mode must be one of {valid_extract_modes}")
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive")
        if self.extract_mode in (ExtractMode.INCREMENTAL.value, ExtractMode.CDC.value) and not self.watermark_col:
            raise ValueError("watermark_col is required for INCREMENTAL and CDC extract modes")


class RawLandingProcessor:
    """
    Handles landing of raw records into the RAW zone with compliance metadata:
    load timestamp, source system, row hash, and batch ID.
    """

    def __init__(self, zone_config: LakehouseZoneConfig):
        self.zone_config = zone_config
        self._batch_registry: Dict[str, List[Dict]] = {}

    def land_record(
        self,
        record: Dict[str, Any],
        source_name: str,
        load_timestamp: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Enrich a raw record with compliance metadata:
        _raw_load_ts, _source_system, _row_hash (MD5), _batch_id.
        Returns the enriched record (original record is not mutated).
        """
        if load_timestamp is None:
            load_timestamp = datetime.utcnow()
        batch_id = str(uuid.uuid4())
        canonical = str(sorted(record.items()))
        row_hash = hashlib.md5(canonical.encode()).hexdigest()
        enriched = {
            **record,
            "_raw_load_ts": load_timestamp.isoformat(),
            "_source_system": source_name,
            "_row_hash": row_hash,
            "_batch_id": batch_id,
        }
        if source_name not in self._batch_registry:
            self._batch_registry[source_name] = []
        self._batch_registry[source_name].append(enriched)
        return enriched

    def validate_schema(
        self,
        records: List[Dict[str, Any]],
        expected_columns: List[str],
    ) -> Dict[str, Any]:
        """
        Validate that each record contains all expected columns.
        Returns: {valid_count, invalid_count, schema_violations: list of {record_index, missing_columns}}
        """
        valid_count = 0
        invalid_count = 0
        schema_violations = []
        for idx, record in enumerate(records):
            missing = [col for col in expected_columns if col not in record]
            if missing:
                invalid_count += 1
                schema_violations.append({"record_index": idx, "missing_columns": missing})
            else:
                valid_count += 1
        return {
            "valid_count": valid_count,
            "invalid_count": invalid_count,
            "schema_violations": schema_violations,
        }

    def compute_load_stats(
        self,
        records: List[Dict[str, Any]],
        source_name: str,
    ) -> Dict[str, Any]:
        """
        Compute load statistics: record_count, null_rate_per_col, duplicate_rate,
        earliest_date, latest_date (from _raw_load_ts if present).
        """
        if not records:
            return {
                "record_count": 0,
                "null_rate_per_col": {},
                "duplicate_rate": 0.0,
                "earliest_date": None,
                "latest_date": None,
            }

        record_count = len(records)
        all_keys = set()
        for r in records:
            all_keys.update(r.keys())

        null_rate_per_col: Dict[str, float] = {}
        for col in all_keys:
            null_vals = sum(1 for r in records if r.get(col) is None)
            null_rate_per_col[col] = round(null_vals / record_count, 4)

        hashes = []
        for r in records:
            canonical = str(sorted({k: v for k, v in r.items() if not k.startswith("_")}.items()))
            hashes.append(hashlib.md5(canonical.encode()).hexdigest())
        duplicate_rate = round(1 - (len(set(hashes)) / record_count), 4)

        timestamps = []
        for r in records:
            ts = r.get("_raw_load_ts")
            if ts:
                try:
                    timestamps.append(datetime.fromisoformat(ts))
                except (ValueError, TypeError):
                    pass

        earliest_date = min(timestamps).isoformat() if timestamps else None
        latest_date = max(timestamps).isoformat() if timestamps else None

        return {
            "record_count": record_count,
            "null_rate_per_col": null_rate_per_col,
            "duplicate_rate": duplicate_rate,
            "earliest_date": earliest_date,
            "latest_date": latest_date,
        }


class SilverRefinery:
    """
    Transforms Bronze records into Silver quality:
    cleansing, deduplication, PII masking, and enrichment.
    """

    def cleanse(
        self,
        records: List[Dict[str, Any]],
        rules_config: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Apply cleansing rules per column config.
        Supported rule types: null_fill, type_cast, regex_validate, range_check.
        Returns (clean_records, rejected_records).
        """
        clean_records = []
        rejected_records = []
        for record in records:
            result = dict(record)
            rejected = False
            rejection_reason = []
            for rule in rules_config:
                col = rule.get("col")
                rule_type = rule.get("type")
                if col is None:
                    continue
                val = result.get(col)
                if rule_type == "null_fill":
                    if val is None:
                        result[col] = rule.get("default")
                elif rule_type == "type_cast":
                    if val is not None:
                        try:
                            target_type = rule.get("target_type", "str")
                            if target_type == "int":
                                result[col] = int(val)
                            elif target_type == "float":
                                result[col] = float(val)
                            elif target_type == "str":
                                result[col] = str(val)
                        except (ValueError, TypeError):
                            rejected = True
                            rejection_reason.append(f"type_cast failed for {col}")
                elif rule_type == "range_check":
                    if val is not None:
                        min_val = rule.get("min")
                        max_val = rule.get("max")
                        try:
                            numeric_val = float(val)
                            if min_val is not None and numeric_val < min_val:
                                rejected = True
                                rejection_reason.append(f"{col}={val} below min {min_val}")
                            if max_val is not None and numeric_val > max_val:
                                rejected = True
                                rejection_reason.append(f"{col}={val} above max {max_val}")
                        except (ValueError, TypeError):
                            rejected = True
                            rejection_reason.append(f"range_check: non-numeric value for {col}")
                elif rule_type == "regex_validate":
                    import re
                    pattern = rule.get("pattern", "")
                    if val is not None:
                        if not re.fullmatch(pattern, str(val)):
                            rejected = True
                            rejection_reason.append(f"{col}='{val}' fails regex '{pattern}'")
            if rejected:
                result["_rejection_reasons"] = rejection_reason
                rejected_records.append(result)
            else:
                clean_records.append(result)
        return clean_records, rejected_records

    def deduplicate(
        self,
        records: List[Dict[str, Any]],
        key_cols: List[str],
        keep_strategy: str,
    ) -> List[Dict[str, Any]]:
        """
        Deduplicate records by key_cols using the specified keep strategy.
        FIRST: keep first occurrence. LAST: keep last. HIGHEST_VERSION: keep record with highest _version field.
        """
        valid_strategies = {s.value for s in KeepStrategy}
        if keep_strategy not in valid_strategies:
            raise ValueError(f"keep_strategy must be one of {valid_strategies}")

        seen: Dict[tuple, Dict[str, Any]] = {}
        for record in records:
            key = tuple(record.get(col) for col in key_cols)
            if key not in seen:
                seen[key] = record
            else:
                if keep_strategy == KeepStrategy.LAST.value:
                    seen[key] = record
                elif keep_strategy == KeepStrategy.HIGHEST_VERSION.value:
                    existing_ver = seen[key].get("_version", 0) or 0
                    current_ver = record.get("_version", 0) or 0
                    if current_ver > existing_ver:
                        seen[key] = record
                # FIRST: do nothing — keep existing
        return list(seen.values())

    def apply_masking(
        self,
        records: List[Dict[str, Any]],
        pii_cols: List[str],
        mask_strategy: str,
    ) -> List[Dict[str, Any]]:
        """
        Apply PII masking to specified columns.
        HASH: MD5 hash. REDACT: replace with '[REDACTED]'. TOKENISE: replace with token_<MD5[:8]>.
        For non-production environments only.
        """
        valid_strategies = {s.value for s in MaskStrategy}
        if mask_strategy not in valid_strategies:
            raise ValueError(f"mask_strategy must be one of {valid_strategies}")

        masked_records = []
        for record in records:
            result = dict(record)
            for col in pii_cols:
                if col in result and result[col] is not None:
                    original = str(result[col])
                    hashed = hashlib.md5(original.encode()).hexdigest()
                    if mask_strategy == MaskStrategy.HASH.value:
                        result[col] = hashed
                    elif mask_strategy == MaskStrategy.REDACT.value:
                        result[col] = "[REDACTED]"
                    elif mask_strategy == MaskStrategy.TOKENISE.value:
                        result[col] = f"token_{hashed[:8]}"
            masked_records.append(result)
        return masked_records

    def enrich(
        self,
        records: List[Dict[str, Any]],
        lookup_dict: Dict[Any, Dict[str, Any]],
        join_col: str,
        enrich_cols: List[str],
    ) -> List[Dict[str, Any]]:
        """
        Left-join enrichment: add columns from lookup_dict keyed by join_col value.
        Records without a match get None for each enrich column.
        """
        enriched_records = []
        for record in records:
            result = dict(record)
            join_val = record.get(join_col)
            lookup_row = lookup_dict.get(join_val, {})
            for col in enrich_cols:
                result[col] = lookup_row.get(col)
            enriched_records.append(result)
        return enriched_records


class GoldPublisher:
    """
    Publishes curated Gold datasets for Power BI consumption:
    regulatory dataset filtering, completeness validation, and publication manifest.
    """

    def build_regulatory_dataset(
        self,
        silver_records: List[Dict[str, Any]],
        report_type: str,
        reporting_date: str,
    ) -> List[Dict[str, Any]]:
        """
        Filter and aggregate Silver records for a specific regulatory report type and date.
        Records are filtered by _report_type (if present) or returned all if no filter applies.
        reporting_date is added to each output record as _reporting_date.
        """
        filtered = []
        for record in silver_records:
            rec_type = record.get("_report_type")
            if rec_type is None or rec_type == report_type:
                result = dict(record)
                result["_reporting_date"] = reporting_date
                result["_report_type"] = report_type
                filtered.append(result)
        return filtered

    def validate_completeness(
        self,
        gold_records: List[Dict[str, Any]],
        required_fields: List[str],
        date_range: Tuple[str, str],
    ) -> Dict[str, Any]:
        """
        Validate completeness of Gold records:
        checks required fields are non-null and that all dates in date_range are represented.
        Returns: {complete: bool, missing_dates: list, missing_fields: list, completeness_pct}
        """
        missing_fields_per_record = []
        for record in gold_records:
            for field_name in required_fields:
                if record.get(field_name) is None:
                    missing_fields_per_record.append(field_name)

        unique_missing_fields = list(set(missing_fields_per_record))

        # Check date coverage — expects _reporting_date field
        start_str, end_str = date_range
        from datetime import timedelta
        try:
            start = datetime.fromisoformat(start_str).date()
            end = datetime.fromisoformat(end_str).date()
            expected_dates = set()
            current = start
            while current <= end:
                expected_dates.add(current.isoformat())
                current += timedelta(days=1)
        except (ValueError, TypeError):
            expected_dates = set()

        present_dates = {str(r.get("_reporting_date", ""))[:10] for r in gold_records if r.get("_reporting_date")}
        missing_dates = sorted(expected_dates - present_dates)

        total_checks = len(gold_records) * len(required_fields) if gold_records and required_fields else 0
        failed_checks = len(missing_fields_per_record)
        completeness_pct = round((1 - failed_checks / total_checks) * 100, 2) if total_checks > 0 else 100.0

        complete = (not unique_missing_fields) and (not missing_dates)

        return {
            "complete": complete,
            "missing_dates": missing_dates,
            "missing_fields": unique_missing_fields,
            "completeness_pct": completeness_pct,
        }

    def publish_to_power_bi(
        self,
        gold_records: List[Dict[str, Any]],
        dataset_name: str,
    ) -> Dict[str, Any]:
        """
        Publish Gold records to Power BI dataset.
        Returns publication manifest: row_count, publish_timestamp, dataset_name.
        """
        publish_timestamp = datetime.utcnow().isoformat()
        return {
            "row_count": len(gold_records),
            "publish_timestamp": publish_timestamp,
            "dataset_name": dataset_name,
            "status": "SUCCESS",
        }

"""
test_lakehouse_pipeline.py
Tests for medallion lakehouse pipeline: RAW landing, Silver refinement, Gold publication.
"""

import pytest
from datetime import datetime, timezone

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from lakehouse_pipeline import (
    LakehouseZoneConfig,
    DataIngestionConfig,
    RawLandingProcessor,
    SilverRefinery,
    GoldPublisher,
    StorageZone,
    SourceType,
    ExtractMode,
    MaskStrategy,
    KeepStrategy,
)


# ─── Fixtures ───────────────────────────────────────────────────────────────

@pytest.fixture
def raw_zone_config():
    return LakehouseZoneConfig(
        zone_name="RAW",
        storage_account="stfcadatalake",
        container="raw",
        path_prefix="/landing",
        retention_days=90,
        encryption_enabled=True,
        access_tier="HOT",
    )


@pytest.fixture
def processor(raw_zone_config):
    return RawLandingProcessor(raw_zone_config)


@pytest.fixture
def refinery():
    return SilverRefinery()


@pytest.fixture
def publisher():
    return GoldPublisher()


@pytest.fixture
def sample_record():
    return {"account_id": "ACC001", "balance": 10000.0, "currency": "GBP", "status": "ACTIVE"}


@pytest.fixture
def sample_records():
    return [
        {"account_id": "ACC001", "balance": 10000.0, "currency": "GBP", "status": "ACTIVE"},
        {"account_id": "ACC002", "balance": None, "currency": "GBP", "status": "INACTIVE"},
        {"account_id": "ACC003", "balance": 5000.0, "currency": "USD", "status": "ACTIVE"},
    ]


# ─── LakehouseZoneConfig Tests ──────────────────────────────────────────────

class TestLakehouseZoneConfig:
    def test_valid_config_creates_successfully(self, raw_zone_config):
        assert raw_zone_config.zone_name == "RAW"
        assert raw_zone_config.retention_days == 90
        assert raw_zone_config.encryption_enabled is True

    def test_invalid_zone_name_raises(self):
        with pytest.raises(ValueError, match="zone_name"):
            LakehouseZoneConfig(
                zone_name="INVALID",
                storage_account="st",
                container="c",
                path_prefix="/",
                retention_days=30,
                encryption_enabled=True,
                access_tier="HOT",
            )

    def test_invalid_retention_days_raises(self):
        with pytest.raises(ValueError, match="retention_days"):
            LakehouseZoneConfig(
                zone_name="SILVER",
                storage_account="st",
                container="c",
                path_prefix="/",
                retention_days=-1,
                encryption_enabled=True,
                access_tier="HOT",
            )

    def test_invalid_access_tier_raises(self):
        with pytest.raises(ValueError, match="access_tier"):
            LakehouseZoneConfig(
                zone_name="GOLD",
                storage_account="st",
                container="c",
                path_prefix="/",
                retention_days=30,
                encryption_enabled=True,
                access_tier="WARM",
            )


# ─── DataIngestionConfig Tests ──────────────────────────────────────────────

class TestDataIngestionConfig:
    def test_valid_full_extract(self):
        config = DataIngestionConfig(
            source_name="FCA_POSITIONS",
            source_type="SQL_SERVER",
            connection_string_key="fca_db_conn",
            extract_mode="FULL",
        )
        assert config.source_name == "FCA_POSITIONS"

    def test_incremental_requires_watermark(self):
        with pytest.raises(ValueError, match="watermark_col"):
            DataIngestionConfig(
                source_name="FCA_POSITIONS",
                source_type="SQL_SERVER",
                connection_string_key="fca_db_conn",
                extract_mode="INCREMENTAL",
                watermark_col=None,
            )

    def test_invalid_source_type_raises(self):
        with pytest.raises(ValueError, match="source_type"):
            DataIngestionConfig(
                source_name="src",
                source_type="ORACLE",
                connection_string_key="key",
                extract_mode="FULL",
            )


# ─── RawLandingProcessor Tests ──────────────────────────────────────────────

class TestRawLandingProcessor:
    def test_land_record_adds_row_hash(self, processor, sample_record):
        enriched = processor.land_record(sample_record, "FCA_POSITIONS")
        assert "_row_hash" in enriched
        assert len(enriched["_row_hash"]) == 32  # MD5 hex length

    def test_land_record_adds_all_metadata(self, processor, sample_record):
        enriched = processor.land_record(sample_record, "FCA_POSITIONS")
        assert "_raw_load_ts" in enriched
        assert "_source_system" in enriched
        assert "_batch_id" in enriched
        assert enriched["_source_system"] == "FCA_POSITIONS"

    def test_land_record_preserves_original_fields(self, processor, sample_record):
        enriched = processor.land_record(sample_record, "FCA_POSITIONS")
        assert enriched["account_id"] == "ACC001"
        assert enriched["balance"] == 10000.0

    def test_land_record_uses_provided_timestamp(self, processor, sample_record):
        ts = datetime(2026, 4, 8, 9, 0, 0)
        enriched = processor.land_record(sample_record, "FCA_POSITIONS", load_timestamp=ts)
        assert "2026-04-08" in enriched["_raw_load_ts"]

    def test_validate_schema_passes_with_all_columns(self, processor):
        records = [{"col_a": 1, "col_b": 2}]
        result = processor.validate_schema(records, ["col_a", "col_b"])
        assert result["valid_count"] == 1
        assert result["invalid_count"] == 0

    def test_validate_schema_fails_missing_column(self, processor):
        records = [{"col_a": 1}]
        result = processor.validate_schema(records, ["col_a", "col_b"])
        assert result["invalid_count"] == 1
        assert "col_b" in result["schema_violations"][0]["missing_columns"]

    def test_compute_load_stats_includes_null_rate(self, processor, sample_records):
        enriched = [processor.land_record(r, "FCA_POSITIONS") for r in sample_records]
        stats = processor.compute_load_stats(enriched, "FCA_POSITIONS")
        assert "null_rate_per_col" in stats
        assert stats["record_count"] == 3

    def test_compute_load_stats_empty_records(self, processor):
        stats = processor.compute_load_stats([], "FCA_POSITIONS")
        assert stats["record_count"] == 0


# ─── SilverRefinery Tests ────────────────────────────────────────────────────

class TestSilverRefinery:
    def test_cleanse_rejects_below_range(self, refinery):
        records = [{"amount": -50.0}]
        rules = [{"col": "amount", "type": "range_check", "min": 0, "max": 1000000}]
        clean, rejected = refinery.cleanse(records, rules)
        assert len(rejected) == 1
        assert len(clean) == 0

    def test_cleanse_null_fill_applies_default(self, refinery):
        records = [{"amount": None}]
        rules = [{"col": "amount", "type": "null_fill", "default": 0.0}]
        clean, rejected = refinery.cleanse(records, rules)
        assert len(clean) == 1
        assert clean[0]["amount"] == 0.0

    def test_cleanse_type_cast_converts_value(self, refinery):
        records = [{"amount": "1234"}]
        rules = [{"col": "amount", "type": "type_cast", "target_type": "float"}]
        clean, rejected = refinery.cleanse(records, rules)
        assert len(clean) == 1
        assert isinstance(clean[0]["amount"], float)

    def test_cleanse_regex_reject_invalid_format(self, refinery):
        records = [{"postcode": "INVALID"}]
        rules = [{"col": "postcode", "type": "regex_validate", "pattern": r"[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}"}]
        clean, rejected = refinery.cleanse(records, rules)
        assert len(rejected) == 1

    def test_deduplicate_last_keeps_most_recent(self, refinery):
        records = [
            {"id": "A", "value": 100},
            {"id": "A", "value": 200},
        ]
        deduped = refinery.deduplicate(records, ["id"], "LAST")
        assert len(deduped) == 1
        assert deduped[0]["value"] == 200

    def test_deduplicate_first_keeps_first(self, refinery):
        records = [
            {"id": "A", "value": 100},
            {"id": "A", "value": 200},
        ]
        deduped = refinery.deduplicate(records, ["id"], "FIRST")
        assert len(deduped) == 1
        assert deduped[0]["value"] == 100

    def test_deduplicate_highest_version_keeps_max(self, refinery):
        records = [
            {"id": "A", "_version": 1, "value": 100},
            {"id": "A", "_version": 3, "value": 300},
            {"id": "A", "_version": 2, "value": 200},
        ]
        deduped = refinery.deduplicate(records, ["id"], "HIGHEST_VERSION")
        assert deduped[0]["_version"] == 3

    def test_masking_hash_changes_value(self, refinery):
        records = [{"name": "John Doe", "email": "john@example.com"}]
        masked = refinery.apply_masking(records, ["name", "email"], "HASH")
        assert masked[0]["name"] != "John Doe"
        assert len(masked[0]["name"]) == 32

    def test_masking_redact_replaces_with_placeholder(self, refinery):
        records = [{"name": "Jane Smith"}]
        masked = refinery.apply_masking(records, ["name"], "REDACT")
        assert masked[0]["name"] == "[REDACTED]"

    def test_masking_tokenise_creates_token(self, refinery):
        records = [{"name": "Alice"}]
        masked = refinery.apply_masking(records, ["name"], "TOKENISE")
        assert masked[0]["name"].startswith("token_")

    def test_enrich_adds_column_from_lookup(self, refinery):
        records = [{"product_id": "P001", "amount": 500}]
        lookup = {"P001": {"product_name": "FCA Bond", "category": "Fixed Income"}}
        enriched = refinery.enrich(records, lookup, "product_id", ["product_name", "category"])
        assert enriched[0]["product_name"] == "FCA Bond"

    def test_enrich_no_match_gives_none(self, refinery):
        records = [{"product_id": "UNKNOWN"}]
        lookup = {"P001": {"product_name": "FCA Bond"}}
        enriched = refinery.enrich(records, lookup, "product_id", ["product_name"])
        assert enriched[0]["product_name"] is None


# ─── GoldPublisher Tests ─────────────────────────────────────────────────────

class TestGoldPublisher:
    def test_regulatory_dataset_filtered_to_report_type(self, publisher):
        records = [
            {"_report_type": "CMAR", "amount": 100},
            {"_report_type": "GABRIEL", "amount": 200},
        ]
        result = publisher.build_regulatory_dataset(records, "CMAR", "2026-03-31")
        assert len(result) == 1
        assert result[0]["_report_type"] == "CMAR"

    def test_regulatory_dataset_adds_reporting_date(self, publisher):
        records = [{"amount": 100}]
        result = publisher.build_regulatory_dataset(records, "CMAR", "2026-03-31")
        assert result[0]["_reporting_date"] == "2026-03-31"

    def test_completeness_check_detects_missing_dates(self, publisher):
        records = [{"amount": 100, "_reporting_date": "2026-01-01"}]
        result = publisher.validate_completeness(records, ["amount"], ("2026-01-01", "2026-01-03"))
        assert "2026-01-02" in result["missing_dates"]
        assert "2026-01-03" in result["missing_dates"]

    def test_completeness_check_passes_when_complete(self, publisher):
        records = [{"amount": 100, "status": "ACTIVE"}]
        result = publisher.validate_completeness(records, ["amount", "status"], ("2026-01-01", "2026-01-01"))
        assert result["completeness_pct"] == 100.0
        assert result["missing_fields"] == []

    def test_publication_manifest_has_row_count(self, publisher):
        records = [{"account_id": "A1"}, {"account_id": "A2"}]
        manifest = publisher.publish_to_power_bi(records, "FinancialPositions_DS")
        assert manifest["row_count"] == 2
        assert manifest["dataset_name"] == "FinancialPositions_DS"
        assert manifest["status"] == "SUCCESS"

    def test_publication_manifest_has_timestamp(self, publisher):
        records = [{"account_id": "A1"}]
        manifest = publisher.publish_to_power_bi(records, "DS1")
        assert "publish_timestamp" in manifest
        assert len(manifest["publish_timestamp"]) > 0

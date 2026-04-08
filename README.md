# nonstop-fca-data-lakehouse-poc — FCA-Regulated Azure Data Lakehouse Framework

A production-pattern POC demonstrating Azure Data Lakehouse delivery, Power BI semantic layer design,
FCA-aligned data governance, and regulatory data quality scoring for financial services environments.

Built to demonstrate capabilities aligned with the NonStop Consulting Data Consultant role
(FCA-regulated financial services client, Kent).

---

## What This Demonstrates

- **Medallion lakehouse pipeline** (RAW/BRONZE/SILVER/GOLD) with compliance metadata attachment,
  schema validation, data quality rules, PII masking, deduplication, enrichment, and Gold publication
- **FCA-aligned audit trail and data lineage** — AuditTrailManager with suspicious activity detection,
  DataLineageTracker with full upstream/downstream chain and impact analysis, and RetentionEnforcer
  with legal hold, archive, and delete decision logic
- **Power BI semantic model with fiscal calendar and RLS** — FCA April-start fiscal year calendar,
  DAX KPI measure generation (SUM/COUNT/YTD/MTD/MOM), row-level security validation, and
  paginated report definitions with tablix and parameter management
- **Regulatory data quality scorecard** — 5-dimension scoring (Completeness, Accuracy, Timeliness,
  Consistency, Uniqueness), tolerance-based period comparison, and submission readiness assessment

---

## Architecture

```
                  AZURE DATA LAKEHOUSE — FCA REGULATED
                  ─────────────────────────────────────
  Source Systems       RAW Zone          BRONZE          SILVER          GOLD
  ─────────────        ────────         ────────        ────────        ────────
  SQL Server    ──►  land_record    ►  schema_val  ►  cleanse      ►  regulatory
  REST API      ──►  _row_hash      ►  null_rate   ►  deduplicate  ►  dataset
  CSV/Parquet   ──►  _source_sys    ►  dup_rate    ►  mask_pii     ►  powerbi
                     _batch_id                       enrich           publish
                                                                      manifest
                                                                        │
                         GOVERNANCE LAYER                              ▼
                  ─────────────────────────────      ┌──────────────────────────┐
                  AuditTrailManager                  │  Power BI Premium         │
                    log_event                        │  Semantic Model           │
                    detect_suspicious                │  - DAX Measures           │
                    generate_access_report           │  - Fiscal Calendar        │
                                                     │  - RLS Roles              │
                  DataLineageTracker                 │  - Paginated Reports      │
                    record_transformation            └──────────────────────────┘
                    get_lineage_chain
                    impact_analysis                  DATA QUALITY SCORECARD
                                                     - COMPLETENESS
                  RetentionEnforcer                  - ACCURACY
                    check_retention                  - TIMELINESS
                    build_manifest                   - CONSISTENCY
                    calculate_savings                - UNIQUENESS
```

---

## Project Structure

```
nonstop-fca-data-lakehouse-poc/
├── README.md
├── requirements.txt
├── .gitignore
├── .env.example
├── src/
│   ├── lakehouse_pipeline.py      # Medallion pipeline: RAW landing, Silver refinement, Gold publish
│   ├── compliance_framework.py   # Audit trails, data lineage, retention enforcement
│   ├── power_bi_layer.py          # Power BI semantic model, RLS, fiscal calendar, paginated reports
│   └── regulatory_reporting.py   # Regulatory report validation, DQ scorecard, submission readiness
└── tests/
    ├── test_lakehouse_pipeline.py  # 18 tests — pipeline, cleansing, dedup, masking, enrichment
    ├── test_compliance_framework.py # 17 tests — audit trail, lineage, retention
    └── test_power_bi_layer.py       # 50 tests — semantic layer, RLS, calendar, DAX, DQ scorecard
```

---

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

Expected output: **85 tests passing**

---

## Key Technical Patterns

### Lakehouse Pipeline (RAW → BRONZE → SILVER → GOLD)

```python
from src.lakehouse_pipeline import RawLandingProcessor, SilverRefinery, GoldPublisher, LakehouseZoneConfig

# RAW landing with compliance metadata
zone = LakehouseZoneConfig("RAW", "stfcadatalake", "raw", "/landing", 90, True, "HOT")
processor = RawLandingProcessor(zone)
enriched = processor.land_record(record, "FCA_POSITIONS")
# Adds: _raw_load_ts, _source_system, _row_hash (MD5), _batch_id

# Silver cleansing with FCA validation rules
refinery = SilverRefinery()
rules = [
    {"col": "amount", "type": "range_check", "min": 0, "max": 10_000_000},
    {"col": "account_id", "type": "regex_validate", "pattern": r"ACC\d{6}"},
]
clean, rejected = refinery.cleanse(records, rules)
masked = refinery.apply_masking(clean, ["customer_name", "email"], "HASH")

# Gold publication for Power BI
publisher = GoldPublisher()
gold_dataset = publisher.build_regulatory_dataset(silver_records, "CMAR", "2026-03-31")
manifest = publisher.publish_to_power_bi(gold_dataset, "FCA_FinancialPositions")
```

### FCA Audit Trail & Lineage

```python
from src.compliance_framework import AuditTrailManager, DataLineageTracker, AuditEvent

# Log FCA-compliant audit events
manager = AuditTrailManager()
manager.log_event(AuditEvent(event_type="WRITE", user_id="etl_service",
                              resource_path="/gold/positions", timestamp=..., status="SUCCESS"))

# Detect suspicious bulk access
alerts = manager.detect_suspicious_activity(events, [{"rule_type": "BULK_READ", "threshold": 100}])

# Track lineage from SQL Server to Power BI
tracker = DataLineageTracker()
tracker.record_transformation("/raw/sql_server/positions", "/bronze/positions", "bronze_ingest", {...}, "run_001")
tracker.record_transformation("/bronze/positions", "/gold/positions_summary", "gold_aggregate", {...}, "run_002")

chain = tracker.get_lineage_chain("/bronze/positions")
impacted = tracker.impact_analysis("/bronze/positions")  # returns all downstream assets
```

### Power BI Semantic Model & RLS

```python
from src.power_bi_layer import SemanticLayerBuilder, PowerBIDataset, RLSRule

builder = SemanticLayerBuilder()

# FCA fiscal calendar (April start)
calendar = builder.build_dax_calendar(2020, 2030)
# Includes FiscalYear = IF(MONTH([Date]) >= 4, YEAR([Date]), YEAR([Date]) - 1)

# DAX KPI measures with time intelligence
measures = builder.generate_kpi_measures("FactTransactions", [
    {"name": "Total Balance YTD", "base_col": "balance", "agg": "SUM", "time_intel": "YTD"},
    {"name": "Tx Count MoM", "base_col": "tx_id", "agg": "COUNT", "time_intel": "MOM"},
])

# RLS validation
rules = [RLSRule("UK_COMPLIANCE", "FactTransactions", '[region] = "UK"', [...])]
result = builder.validate_rls(rules, dataset)
```

### Regulatory Data Quality Scorecard

```python
from src.regulatory_reporting import DataQualityScorecard

scorecard = DataQualityScorecard()
card = scorecard.build_scorecard(records, "CMAR", "2026-03-31")
# Returns all 5 dimensions + overall_score

comparison = scorecard.compare_to_baseline(current_card, baseline_card)
# Returns: improved_dimensions, degraded_dimensions, delta_per_dimension
```

---

## Alignment with FCA-Regulated Environment Requirements

| Requirement | Implementation |
|---|---|
| Audit trails | `AuditTrailManager.log_event` with event_type, user_id, resource_path, before/after values |
| Data lineage | `DataLineageTracker` recording source → target transformations with column-level mapping |
| Retention policies | `RetentionEnforcer` with RETAIN/ARCHIVE/DELETE/LEGAL_HOLD decisions |
| PII masking | `SilverRefinery.apply_masking` — HASH/REDACT/TOKENISE strategies |
| RLS enforcement | `SemanticLayerBuilder.validate_rls` — table-level DAX filters per compliance role |
| Regulatory DQ | `DataQualityScorecard` — 5-dimension scoring matching FCA data quality standards |
| Fiscal calendar | April-start FiscalYear in DAX calendar for FCA reporting alignment |
| Submission readiness | `ReportValidator.check_submission_readiness` with deadline tracking |

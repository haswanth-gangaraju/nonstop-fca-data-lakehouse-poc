"""
test_power_bi_layer.py
Tests for Power BI semantic layer: datasets, RLS validation, calendar, DAX measures,
paginated reports and row count estimation.
"""

import pytest

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from power_bi_layer import (
    PowerBIDataset,
    RLSRule,
    SemanticLayerBuilder,
    PaginatedReportBuilder,
    RefreshSchedule,
    TimeIntelligence,
)
from regulatory_reporting import DataQualityScorecard, QualityDimension


# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def builder():
    return SemanticLayerBuilder()


@pytest.fixture
def report_builder():
    return PaginatedReportBuilder()


@pytest.fixture
def base_dataset():
    return PowerBIDataset(
        dataset_name="FCA_FinancialPositions",
        tables=[
            {"table_name": "FactTransactions", "source_query": "SELECT * FROM gold.transactions", "storage_mode": "IMPORT"},
            {"table_name": "DimAccount", "source_query": "SELECT * FROM gold.dim_account", "storage_mode": "IMPORT"},
        ],
        refresh_schedule="DAILY",
        rls_enabled=True,
    )


# ─── PowerBIDataset Tests ────────────────────────────────────────────────────

class TestPowerBIDataset:
    def test_valid_dataset_creates_successfully(self, base_dataset):
        assert base_dataset.dataset_name == "FCA_FinancialPositions"
        assert base_dataset.rls_enabled is True

    def test_invalid_refresh_schedule_raises(self):
        with pytest.raises(ValueError, match="refresh_schedule"):
            PowerBIDataset(
                dataset_name="DS",
                tables=[],
                refresh_schedule="YEARLY",
                rls_enabled=False,
            )


# ─── SemanticLayerBuilder Tests ──────────────────────────────────────────────

class TestSemanticLayerBuilder:
    def test_add_table_to_dataset(self, builder, base_dataset):
        new_table = {"table_name": "DimDate", "source_query": "CALENDAR(DATE(2020,1,1), DATE(2030,12,31))", "storage_mode": "IMPORT"}
        updated = builder.add_table(base_dataset, new_table)
        table_names = [t["table_name"] for t in updated.tables]
        assert "DimDate" in table_names

    def test_add_relationship_returns_dict(self, builder):
        rel = builder.add_relationship("FactTransactions", "AccountKey", "DimAccount", "AccountKey", "MANY_TO_ONE")
        assert rel["from_table"] == "FactTransactions"
        assert rel["cardinality"] == "MANY_TO_ONE"
        assert "relationship_id" in rel

    def test_add_relationship_invalid_cardinality_raises(self, builder):
        with pytest.raises(ValueError, match="cardinality"):
            builder.add_relationship("A", "col", "B", "col", "ONE_TO_BILLION")

    def test_dax_calendar_has_fiscal_year_column(self, builder):
        calendar = builder.build_dax_calendar(2020, 2030)
        assert "FiscalYear" in calendar["columns"]

    def test_dax_calendar_fiscal_year_dax_uses_april(self, builder):
        calendar = builder.build_dax_calendar(2020, 2030)
        fiscal_dax = calendar["dax_expressions"]["FiscalYear"]
        assert "4" in fiscal_dax  # April start

    def test_dax_calendar_includes_all_required_columns(self, builder):
        calendar = builder.build_dax_calendar(2020, 2030)
        required = ["Date", "Year", "Quarter", "Month", "MonthName", "WeekNum", "DayOfWeek", "IsWeekend", "FiscalYear"]
        for col in required:
            assert col in calendar["columns"], f"Missing column: {col}"

    def test_dax_calendar_invalid_range_raises(self, builder):
        with pytest.raises(ValueError, match="start_year"):
            builder.build_dax_calendar(2030, 2020)

    def test_generate_kpi_measures_sum_measure(self, builder):
        specs = [{"name": "Total Balance", "base_col": "balance", "agg": "SUM", "time_intel": "NONE"}]
        measures = builder.generate_kpi_measures("FactTransactions", specs)
        assert len(measures) == 1
        assert measures[0]["name"] == "Total Balance"
        assert "SUM" in measures[0]["dax"]

    def test_generate_kpi_ytd_measure_contains_totalytd(self, builder):
        specs = [{"name": "Balance YTD", "base_col": "balance", "agg": "SUM", "time_intel": "YTD"}]
        measures = builder.generate_kpi_measures("FactTransactions", specs)
        assert "TOTALYTD" in measures[0]["dax"]

    def test_generate_kpi_mtd_measure_contains_totalmtd(self, builder):
        specs = [{"name": "Balance MTD", "base_col": "balance", "agg": "SUM", "time_intel": "MTD"}]
        measures = builder.generate_kpi_measures("FactTransactions", specs)
        assert "TOTALMTD" in measures[0]["dax"]

    def test_generate_kpi_mom_measure_uses_dateadd(self, builder):
        specs = [{"name": "Balance MoM", "base_col": "balance", "agg": "SUM", "time_intel": "MOM"}]
        measures = builder.generate_kpi_measures("FactTransactions", specs)
        assert "DATEADD" in measures[0]["dax"]

    def test_validate_rls_valid_rules(self, builder, base_dataset):
        rules = [
            RLSRule(
                role_name="UK_COMPLIANCE",
                table_name="FactTransactions",
                filter_dax="[region] = \"UK\"",
                user_principal_mapping=[{"user": "compliance@firm.com", "value": "UK"}],
            )
        ]
        result = builder.validate_rls(rules, base_dataset)
        assert result.is_valid is True
        assert len(result.errors) == 0

    def test_validate_rls_fails_unknown_table(self, builder, base_dataset):
        rules = [
            RLSRule(
                role_name="UNKNOWN_ROLE",
                table_name="NonExistentTable",
                filter_dax="[col] = 1",
            )
        ]
        result = builder.validate_rls(rules, base_dataset)
        assert result.is_valid is False
        assert len(result.errors) > 0

    def test_validate_rls_fails_empty_filter_dax(self, builder, base_dataset):
        rules = [
            RLSRule(
                role_name="EMPTY_ROLE",
                table_name="FactTransactions",
                filter_dax="",
            )
        ]
        result = builder.validate_rls(rules, base_dataset)
        assert result.is_valid is False


# ─── PaginatedReportBuilder Tests ────────────────────────────────────────────

class TestPaginatedReportBuilder:
    def test_build_report_definition_has_report_name(self, report_builder):
        report_def = report_builder.build_report_definition(
            report_name="FCA CMAR Report",
            dataset_name="FCA_FinancialPositions",
            parameters=[],
            layout={"orientation": "LANDSCAPE", "page_size": "A4"},
        )
        assert report_def["report_name"] == "FCA CMAR Report"
        assert "report_id" in report_def

    def test_add_tablix_has_row_groups(self, report_builder):
        report_def = report_builder.build_report_definition("R1", "DS1", [], {})
        updated = report_builder.add_tablix(
            report_def,
            tablix_name="MainTablix",
            row_groups=["AccountType", "Currency"],
            col_groups=["Month"],
            data_fields=["Balance", "Transactions"],
            totals=True,
        )
        assert len(updated["tablixes"]) == 1
        assert "AccountType" in updated["tablixes"][0]["row_groups"]
        assert updated["tablixes"][0]["totals"] is True

    def test_add_parameter_has_multi_value(self, report_builder):
        report_def = report_builder.build_report_definition("R1", "DS1", [], {})
        updated = report_builder.add_parameter(
            report_def,
            param_name="ReportingDate",
            data_type="DateTime",
            prompt="Select Reporting Date",
            multi_value=False,
            available_values=[],
        )
        assert len(updated["parameters"]) == 1
        assert updated["parameters"][0]["multi_value"] is False

    def test_estimate_row_count_positive(self, report_builder):
        params = [{"multi_value": False, "param_name": "Period"}]
        estimate = report_builder.estimate_row_count(params, base_row_count=100000)
        assert estimate > 0
        assert estimate < 100000

    def test_estimate_row_count_no_params_returns_base(self, report_builder):
        estimate = report_builder.estimate_row_count([], base_row_count=50000)
        assert estimate == 50000

    def test_estimate_row_count_multi_value_less_reduction(self, report_builder):
        single_val_params = [{"multi_value": False}]
        multi_val_params = [{"multi_value": True}]
        estimate_single = report_builder.estimate_row_count(single_val_params, 100000)
        estimate_multi = report_builder.estimate_row_count(multi_val_params, 100000)
        assert estimate_multi > estimate_single


# ─── DataQualityScorecard Tests ──────────────────────────────────────────────

class TestDataQualityScorecard:
    @pytest.fixture
    def scorecard(self):
        return DataQualityScorecard()

    @pytest.fixture
    def clean_records(self):
        return [
            {"account_id": "A1", "balance": 1000.0, "status": "ACTIVE"},
            {"account_id": "A2", "balance": 2000.0, "status": "ACTIVE"},
            {"account_id": "A3", "balance": 3000.0, "status": "INACTIVE"},
        ]

    def test_completeness_100_for_clean_data(self, scorecard, clean_records):
        score = scorecard.compute_dimension_score(clean_records, "COMPLETENESS")
        assert score == 100.0

    def test_uniqueness_100_for_unique_records(self, scorecard, clean_records):
        score = scorecard.compute_dimension_score(clean_records, "UNIQUENESS")
        assert score == 100.0

    def test_uniqueness_below_100_for_duplicates(self, scorecard):
        records = [
            {"account_id": "A1", "balance": 1000.0},
            {"account_id": "A1", "balance": 1000.0},
        ]
        score = scorecard.compute_dimension_score(records, "UNIQUENESS")
        assert score < 100.0

    def test_build_scorecard_has_all_dimensions(self, scorecard, clean_records):
        card = scorecard.build_scorecard(clean_records, "CMAR", "2026-04-08")
        assert "COMPLETENESS" in card["dimensions"]
        assert "ACCURACY" in card["dimensions"]
        assert "TIMELINESS" in card["dimensions"]
        assert "CONSISTENCY" in card["dimensions"]
        assert "UNIQUENESS" in card["dimensions"]

    def test_build_scorecard_has_overall_score(self, scorecard, clean_records):
        card = scorecard.build_scorecard(clean_records, "CMAR", "2026-04-08")
        assert "overall_score" in card
        assert 0 <= card["overall_score"] <= 100

    def test_compare_to_baseline_detects_degraded_dimensions(self, scorecard):
        current = {"dimensions": {"COMPLETENESS": 90.0, "UNIQUENESS": 100.0}}
        baseline = {"dimensions": {"COMPLETENESS": 95.0, "UNIQUENESS": 100.0}}
        comparison = scorecard.compare_to_baseline(current, baseline)
        assert "COMPLETENESS" in comparison["degraded_dimensions"]

    def test_compare_to_baseline_detects_improved_dimensions(self, scorecard):
        current = {"dimensions": {"COMPLETENESS": 98.0, "UNIQUENESS": 100.0}}
        baseline = {"dimensions": {"COMPLETENESS": 90.0, "UNIQUENESS": 95.0}}
        comparison = scorecard.compare_to_baseline(current, baseline)
        assert "COMPLETENESS" in comparison["improved_dimensions"]
        assert "UNIQUENESS" in comparison["improved_dimensions"]

    def test_compare_delta_per_dimension_values(self, scorecard):
        current = {"dimensions": {"COMPLETENESS": 95.0}}
        baseline = {"dimensions": {"COMPLETENESS": 90.0}}
        comparison = scorecard.compare_to_baseline(current, baseline)
        assert comparison["delta_per_dimension"]["COMPLETENESS"] == 5.0

    def test_invalid_dimension_raises(self, scorecard):
        with pytest.raises(ValueError, match="dimension"):
            scorecard.compute_dimension_score([{"col": 1}], "INVALID_DIM")

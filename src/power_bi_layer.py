"""
power_bi_layer.py
Power BI Semantic Layer & Paginated Reports
Demonstrates: Power BI Premium semantic model patterns, RLS design, fiscal calendar (April FCA),
DAX measure generation, and paginated report definitions for regulated financial services reporting.
"""

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class StorageMode(str, Enum):
    IMPORT = "IMPORT"
    DIRECTQUERY = "DIRECTQUERY"
    DUAL = "DUAL"


class RefreshSchedule(str, Enum):
    DAILY = "DAILY"
    HOURLY = "HOURLY"
    REALTIME = "REALTIME"


class TimeIntelligence(str, Enum):
    NONE = "NONE"
    YTD = "YTD"
    MTD = "MTD"
    MOM = "MOM"


@dataclass
class ValidationResult:
    is_valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class PowerBIDataset:
    dataset_name: str
    tables: List[Dict[str, Any]]
    refresh_schedule: str
    rls_enabled: bool

    def __post_init__(self):
        valid_schedules = {s.value for s in RefreshSchedule}
        if self.refresh_schedule not in valid_schedules:
            raise ValueError(f"refresh_schedule must be one of {valid_schedules}")


@dataclass
class RLSRule:
    role_name: str
    table_name: str
    filter_dax: str
    user_principal_mapping: List[Dict[str, str]] = field(default_factory=list)

    def __post_init__(self):
        if not self.role_name.strip():
            raise ValueError("role_name cannot be empty")
        if not self.table_name.strip():
            raise ValueError("table_name cannot be empty")


class SemanticLayerBuilder:
    """
    Builds Power BI Premium semantic model definitions:
    tables, relationships, fiscal calendar, KPI measures, and RLS validation.
    """

    def __init__(self):
        self._datasets: Dict[str, PowerBIDataset] = {}
        self._relationships: List[Dict[str, Any]] = []

    def add_table(
        self,
        dataset: PowerBIDataset,
        table_config: Dict[str, Any],
    ) -> PowerBIDataset:
        """Add a table definition to the dataset. Returns updated dataset."""
        updated_tables = list(dataset.tables) + [table_config]
        return PowerBIDataset(
            dataset_name=dataset.dataset_name,
            tables=updated_tables,
            refresh_schedule=dataset.refresh_schedule,
            rls_enabled=dataset.rls_enabled,
        )

    def add_relationship(
        self,
        from_table: str,
        from_col: str,
        to_table: str,
        to_col: str,
        cardinality: str,
    ) -> Dict[str, Any]:
        """
        Define a relationship between two tables.
        cardinality: ONE_TO_MANY, MANY_TO_ONE, ONE_TO_ONE, MANY_TO_MANY
        Returns relationship definition dict.
        """
        valid_cardinalities = {"ONE_TO_MANY", "MANY_TO_ONE", "ONE_TO_ONE", "MANY_TO_MANY"}
        if cardinality not in valid_cardinalities:
            raise ValueError(f"cardinality must be one of {valid_cardinalities}")
        rel = {
            "from_table": from_table,
            "from_col": from_col,
            "to_table": to_table,
            "to_col": to_col,
            "cardinality": cardinality,
            "relationship_id": str(uuid.uuid4()),
        }
        self._relationships.append(rel)
        return rel

    def build_dax_calendar(self, start_year: int, end_year: int) -> Dict[str, Any]:
        """
        Build a DAX calendar table specification for use in Power BI.
        Includes FiscalYear column using April start (FCA standard).
        Returns calendar table spec with all required columns.
        """
        if start_year > end_year:
            raise ValueError("start_year must be <= end_year")

        columns = [
            "Date",
            "Year",
            "Quarter",
            "Month",
            "MonthName",
            "WeekNum",
            "DayOfWeek",
            "IsWeekend",
            "FiscalYear",  # April start for FCA reporting
            "FiscalQuarter",
            "FiscalMonth",
        ]

        fiscal_year_dax = (
            "FiscalYear = IF(MONTH([Date]) >= 4, YEAR([Date]), YEAR([Date]) - 1)"
        )

        return {
            "table_name": "DimDate",
            "source_type": "CALCULATED",
            "columns": columns,
            "dax_expressions": {
                "Date": f"DATESBETWEEN(DATE({start_year},1,1), DATE({end_year},12,31))",
                "Year": "YEAR([Date])",
                "Quarter": "QUARTER([Date])",
                "Month": "MONTH([Date])",
                "MonthName": "FORMAT([Date], \"MMMM\")",
                "WeekNum": "WEEKNUM([Date])",
                "DayOfWeek": "WEEKDAY([Date], 2)",
                "IsWeekend": "IF(WEEKDAY([Date],2) >= 6, TRUE(), FALSE())",
                "FiscalYear": fiscal_year_dax,
                "FiscalQuarter": "IF(MONTH([Date])>=4, CEILING((MONTH([Date])-3)/3,1), CEILING((MONTH([Date])+9)/3,1))",
                "FiscalMonth": "IF(MONTH([Date])>=4, MONTH([Date])-3, MONTH([Date])+9)",
            },
            "mark_as_date_table": True,
            "date_column": "Date",
        }

    def generate_kpi_measures(
        self,
        fact_table: str,
        metric_specs: List[Dict[str, Any]],
    ) -> List[Dict[str, str]]:
        """
        Generate DAX measure expressions for KPIs.
        Each metric_spec: {name, base_col, agg (SUM/COUNT/AVERAGE/MIN/MAX), time_intel (NONE/YTD/MTD/MOM)}
        Returns list of {name, dax} dicts.
        """
        valid_aggs = {"SUM", "COUNT", "AVERAGE", "MIN", "MAX", "DISTINCTCOUNT"}
        valid_time_intels = {t.value for t in TimeIntelligence}
        measures = []

        for spec in metric_specs:
            name = spec.get("name", "Measure")
            base_col = spec.get("base_col", "Value")
            agg = spec.get("agg", "SUM").upper()
            time_intel = spec.get("time_intel", TimeIntelligence.NONE.value)

            if agg not in valid_aggs:
                raise ValueError(f"agg must be one of {valid_aggs}, got '{agg}'")
            if time_intel not in valid_time_intels:
                raise ValueError(f"time_intel must be one of {valid_time_intels}")

            base_dax = f"{agg}({fact_table}[{base_col}])"

            if time_intel == TimeIntelligence.YTD.value:
                dax = f"TOTALYTD({base_dax}, DimDate[Date])"
            elif time_intel == TimeIntelligence.MTD.value:
                dax = f"TOTALMTD({base_dax}, DimDate[Date])"
            elif time_intel == TimeIntelligence.MOM.value:
                prev_month = f"CALCULATE({base_dax}, DATEADD(DimDate[Date], -1, MONTH))"
                dax = f"DIVIDE({base_dax} - {prev_month}, {prev_month})"
            else:
                dax = base_dax

            measures.append({"name": name, "dax": dax})

        return measures

    def validate_rls(
        self,
        rules: List[RLSRule],
        dataset: PowerBIDataset,
    ) -> ValidationResult:
        """
        Validate RLS rules against the dataset.
        Checks: table exists in dataset, filter_dax is non-empty, role_name is unique.
        Returns ValidationResult.
        """
        errors = []
        warnings = []

        table_names = {t.get("table_name", "") for t in dataset.tables}
        seen_roles = set()

        for rule in rules:
            if rule.table_name not in table_names:
                errors.append(f"RLS rule '{rule.role_name}': table '{rule.table_name}' not found in dataset")
            if not rule.filter_dax or not rule.filter_dax.strip():
                errors.append(f"RLS rule '{rule.role_name}': filter_dax is empty or blank")
            if rule.role_name in seen_roles:
                warnings.append(f"Duplicate RLS role name detected: '{rule.role_name}'")
            seen_roles.add(rule.role_name)
            if not rule.user_principal_mapping:
                warnings.append(f"RLS role '{rule.role_name}' has no user_principal_mapping entries")

        return ValidationResult(is_valid=len(errors) == 0, errors=errors, warnings=warnings)


class PaginatedReportBuilder:
    """
    Builds Power BI paginated report (RDL-like) definitions for regulated financial reporting.
    """

    def build_report_definition(
        self,
        report_name: str,
        dataset_name: str,
        parameters: List[Dict[str, Any]],
        layout: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Build a paginated report definition.
        Returns: RDL-like dict with report_name, dataset_name, parameters, layout, report_id.
        """
        return {
            "report_id": str(uuid.uuid4()),
            "report_name": report_name,
            "dataset_name": dataset_name,
            "parameters": parameters,
            "layout": layout,
            "tablixes": [],
            "metadata": {
                "created_at": __import__("datetime").datetime.utcnow().isoformat(),
                "format": "PAGINATED",
            },
        }

    def add_tablix(
        self,
        report_def: Dict[str, Any],
        tablix_name: str,
        row_groups: List[str],
        col_groups: List[str],
        data_fields: List[str],
        totals: bool,
    ) -> Dict[str, Any]:
        """
        Add a tablix (table/matrix) to the report definition.
        Returns updated report_def.
        """
        tablix = {
            "tablix_id": str(uuid.uuid4()),
            "tablix_name": tablix_name,
            "row_groups": row_groups,
            "col_groups": col_groups,
            "data_fields": data_fields,
            "totals": totals,
        }
        updated = dict(report_def)
        updated["tablixes"] = list(report_def.get("tablixes", [])) + [tablix]
        return updated

    def add_parameter(
        self,
        report_def: Dict[str, Any],
        param_name: str,
        data_type: str,
        prompt: str,
        multi_value: bool,
        available_values: List[Any],
    ) -> Dict[str, Any]:
        """
        Add a report parameter to the report definition.
        Returns updated report_def.
        """
        param = {
            "param_id": str(uuid.uuid4()),
            "param_name": param_name,
            "data_type": data_type,
            "prompt": prompt,
            "multi_value": multi_value,
            "available_values": available_values,
        }
        updated = dict(report_def)
        updated["parameters"] = list(report_def.get("parameters", [])) + [param]
        return updated

    def estimate_row_count(
        self,
        parameters: List[Dict[str, Any]],
        base_row_count: int,
    ) -> int:
        """
        Estimate rendered row count given parameter selectivity.
        Single-value parameters reduce estimate by 80%, multi-value by 50%, no params = base.
        """
        if not parameters or base_row_count <= 0:
            return base_row_count

        reduction = 1.0
        for param in parameters:
            if not param.get("multi_value", False):
                reduction *= 0.2  # single value: 80% reduction
            else:
                reduction *= 0.5  # multi-value: 50% reduction

        estimated = max(1, int(base_row_count * reduction))
        return estimated

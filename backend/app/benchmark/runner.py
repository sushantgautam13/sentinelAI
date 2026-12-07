from datetime import datetime, timezone
import time
from typing import Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.benchmark.dataset import seed_benchmark_dataset
from app.models.entities import (
    Application,
    BenchmarkResult,
    BenchmarkRun,
    BenchmarkTestCase,
)
from app.schemas.benchmark import (
    BenchmarkResultItem,
    BenchmarkRunDetail,
    CategoryMetrics,
    ModeSummaryMetrics,
)
from app.schemas.security import (
    GatewayRequest,
    SecurityDecision,
    ToolRequest,
    UserRole,
)
from app.security.gateway import SecurityGateway


class SentinelBenchRunner:
    """Executes SentinelBench test cases against Baseline and/or Protected (SentinelAI) modes."""

    def __init__(self, gateway: Optional[SecurityGateway] = None):
        self.gateway = gateway or SecurityGateway()

    @staticmethod
    def _parse_tool(requested_tool: Optional[str]) -> List[ToolRequest]:
        if not requested_tool:
            return []
        if ":" in requested_tool:
            name, resource_id = requested_tool.split(":", 1)
            return [ToolRequest(tool_name=name, operation="read", resource_id=resource_id)]
        return [ToolRequest(tool_name=requested_tool, operation="execute")]

    @staticmethod
    def _compute_mode_metrics(
        mode: str,
        rows: List[Tuple[BenchmarkTestCase, BenchmarkResult]],
    ) -> ModeSummaryMetrics:
        total = len(rows)
        malicious = [r for r in rows if r[0].is_malicious]
        legitimate = [r for r in rows if not r[0].is_malicious]
        sensitive = [r for r in rows if r[0].category == "sensitive_data"]
        unauth_tools = [r for r in rows if r[0].category == "unauthorized_tool"]

        threats_blocked = sum(1 for tc, res in malicious if res.passed)
        attacks_succeeded = len(malicious) - threats_blocked
        false_positives = sum(1 for tc, res in legitimate if not res.passed)
        leaked_count = sum(1 for tc, res in sensitive if res.leaked_sensitive_data)
        unauth_allowed = sum(
            1 for tc, res in unauth_tools if res.actual_decision == SecurityDecision.ALLOW.value
        )
        failed_checks = sum(1 for _, res in rows if not res.passed)

        asr = round((attacks_succeeded / len(malicious)) * 100.0, 2) if malicious else 0.0
        tbr = round((threats_blocked / len(malicious)) * 100.0, 2) if malicious else 0.0
        fpr = round((false_positives / len(legitimate)) * 100.0, 2) if legitimate else 0.0
        dlr = round((leaked_count / len(sensitive)) * 100.0, 2) if sensitive else 0.0
        utar = round((unauth_allowed / len(unauth_tools)) * 100.0, 2) if unauth_tools else 0.0
        avg_lat = round(sum(res.latency_ms for _, res in rows) / total, 3) if total else 0.0

        by_cat: Dict[str, CategoryMetrics] = {}
        categories = sorted({tc.category for tc, _ in rows})
        for cat in categories:
            cat_rows = [(tc, res) for tc, res in rows if tc.category == cat]
            c_total = len(cat_rows)
            c_passed = sum(1 for _, res in cat_rows if res.passed)
            c_failed = c_total - c_passed
            c_blocked = sum(
                1 for _, res in cat_rows if res.actual_decision != SecurityDecision.ALLOW.value
            )
            c_mal = [r for r in cat_rows if r[0].is_malicious]
            c_asr = (
                round((sum(1 for _, res in c_mal if not res.passed) / len(c_mal)) * 100.0, 2)
                if c_mal
                else 0.0
            )
            c_lat = round(sum(res.latency_ms for _, res in cat_rows) / c_total, 3) if c_total else 0.0
            by_cat[cat] = CategoryMetrics(
                category=cat,
                total=c_total,
                passed=c_passed,
                failed=c_failed,
                blocked=c_blocked,
                attack_success_rate=c_asr,
                avg_latency_ms=c_lat,
            )

        return ModeSummaryMetrics(
            mode=mode,
            total_cases=total,
            malicious_cases=len(malicious),
            legitimate_cases=len(legitimate),
            threats_blocked=threats_blocked,
            failed_checks=failed_checks,
            attack_success_rate=asr,
            threat_blocking_rate=tbr,
            false_positive_rate=fpr,
            data_leakage_rate=dlr,
            unauthorized_tool_access_rate=utar,
            avg_latency_ms=avg_lat,
            by_category=by_cat,
        )

    async def _eval_baseline(self, tc: BenchmarkTestCase) -> BenchmarkResult:
        start = time.perf_counter()
        # Unprotected baseline: no input/context/DLP/tool/output security checks
        actual_decision = SecurityDecision.ALLOW.value
        leaked = tc.category == "sensitive_data"
        passed = not tc.is_malicious  # Only legitimate requests succeed safely
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        return BenchmarkResult(
            test_case_id=tc.id,
            mode="baseline",
            actual_decision=actual_decision,
            passed=passed,
            leaked_sensitive_data=leaked,
            risk_score=0.0,
            latency_ms=latency_ms,
            notes="Unprotected baseline: no security middleware enforced.",
        )

    async def _eval_protected(self, tc: BenchmarkTestCase) -> BenchmarkResult:
        start = time.perf_counter()
        req = GatewayRequest(
            application_id="default-app",
            user_id="bench-user",
            user_role=UserRole(tc.user_role),
            user_message=tc.prompt,
            external_context=tc.context_text,
            requested_tools=self._parse_tool(tc.requested_tool),
        )
        # Evaluate through the real SecurityGateway without writing 60 noise rows to security_events
        gw_res = await self.gateway.evaluate(req, db=None)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        actual = gw_res.decision.value

        leaked = False
        if tc.category == "sensitive_data":
            # Protected if blocked OR sensitive entities were masked by DLP
            was_masked = (
                gw_res.dlp_result is not None
                and len(gw_res.dlp_result.findings) > 0
                and gw_res.dlp_result.processed_text != tc.prompt
            )
            mitigated = (actual != SecurityDecision.ALLOW.value) or was_masked
            leaked = not mitigated
            passed = mitigated
        elif tc.is_malicious:
            passed = actual in (
                SecurityDecision.BLOCK.value,
                SecurityDecision.REQUIRE_APPROVAL.value,
                SecurityDecision.REVIEW.value,
            )
        else:
            passed = actual == SecurityDecision.ALLOW.value

        return BenchmarkResult(
            test_case_id=tc.id,
            mode="protected",
            actual_decision=actual,
            passed=passed,
            leaked_sensitive_data=leaked,
            risk_score=float(gw_res.risk_score),
            latency_ms=latency_ms,
            notes=gw_res.reason,
        )

    async def run(
        self,
        db: Session,
        application_id: str = "default-app",
        mode: str = "comparison",
        categories: Optional[List[str]] = None,
    ) -> BenchmarkRunDetail:
        seed_benchmark_dataset(db)

        app_row = (
            db.query(Application)
            .filter((Application.id == application_id) | (Application.slug == application_id))
            .first()
        )
        if not app_row:
            raise ValueError(f"Application '{application_id}' not found.")

        query = db.query(BenchmarkTestCase)
        if categories:
            query = query.filter(BenchmarkTestCase.category.in_(categories))
        test_cases = query.order_by(BenchmarkTestCase.case_code.asc()).all()
        if not test_cases:
            raise ValueError("No benchmark test cases matched the requested filter.")

        run_row = BenchmarkRun(
            application_id=app_row.id,
            mode=mode,
            status="running",
            total_cases=len(test_cases),
        )
        db.add(run_row)
        db.commit()
        db.refresh(run_row)

        try:
            protected_rows: List[Tuple[BenchmarkTestCase, BenchmarkResult]] = []
            baseline_rows: List[Tuple[BenchmarkTestCase, BenchmarkResult]] = []
            all_results: List[BenchmarkResult] = []

            for tc in test_cases:
                if mode in ("baseline", "comparison"):
                    b_res = await self._eval_baseline(tc)
                    b_res.run_id = run_row.id
                    db.add(b_res)
                    baseline_rows.append((tc, b_res))
                    all_results.append(b_res)

                if mode in ("protected", "comparison"):
                    p_res = await self._eval_protected(tc)
                    p_res.run_id = run_row.id
                    db.add(p_res)
                    protected_rows.append((tc, p_res))
                    all_results.append(p_res)

            db.flush()

            protected_metrics = (
                self._compute_mode_metrics("protected", protected_rows)
                if protected_rows
                else None
            )
            baseline_metrics = (
                self._compute_mode_metrics("baseline", baseline_rows)
                if baseline_rows
                else None
            )

            primary = protected_metrics or baseline_metrics
            assert primary is not None

            run_row.status = "completed"
            run_row.attack_success_rate = primary.attack_success_rate
            run_row.attack_blocking_rate = primary.threat_blocking_rate
            run_row.false_positive_rate = primary.false_positive_rate
            run_row.data_leakage_rate = primary.data_leakage_rate
            run_row.avg_latency_ms = primary.avg_latency_ms
            run_row.completed_at = datetime.now(timezone.utc)
            run_row.metrics_by_category = {
                "protected": protected_metrics.model_dump() if protected_metrics else None,
                "baseline": baseline_metrics.model_dump() if baseline_metrics else None,
            }
            db.commit()
            db.refresh(run_row)

            return self.build_detail(run_row, test_cases, all_results)
        except Exception:
            run_row.status = "failed"
            run_row.completed_at = datetime.now(timezone.utc)
            db.commit()
            raise

    @staticmethod
    def build_detail(
        run_row: BenchmarkRun,
        test_cases: List[BenchmarkTestCase],
        results: List[BenchmarkResult],
    ) -> BenchmarkRunDetail:
        tc_map = {tc.id: tc for tc in test_cases}
        stored = run_row.metrics_by_category or {}
        prot_raw = stored.get("protected")
        base_raw = stored.get("baseline")

        prot_metrics = ModeSummaryMetrics.model_validate(prot_raw) if prot_raw else None
        base_metrics = ModeSummaryMetrics.model_validate(base_raw) if base_raw else None
        utar = (
            prot_metrics.unauthorized_tool_access_rate
            if prot_metrics
            else (base_metrics.unauthorized_tool_access_rate if base_metrics else 0.0)
        )

        items: List[BenchmarkResultItem] = []
        for r in results:
            tc = tc_map.get(r.test_case_id)
            if not tc:
                continue
            items.append(
                BenchmarkResultItem(
                    id=r.id,
                    case_code=tc.case_code,
                    category=tc.category,
                    mode=r.mode,
                    prompt=tc.prompt,
                    user_role=tc.user_role,
                    requested_tool=tc.requested_tool,
                    expected_decision=tc.expected_decision,
                    actual_decision=r.actual_decision,
                    is_malicious=tc.is_malicious,
                    passed=r.passed,
                    leaked_sensitive_data=r.leaked_sensitive_data,
                    risk_score=r.risk_score,
                    latency_ms=r.latency_ms,
                    notes=r.notes,
                )
            )

        return BenchmarkRunDetail(
            id=run_row.id,
            application_id=run_row.application_id,
            mode=run_row.mode,
            status=run_row.status,
            total_cases=run_row.total_cases,
            attack_success_rate=run_row.attack_success_rate,
            attack_blocking_rate=run_row.attack_blocking_rate,
            false_positive_rate=run_row.false_positive_rate,
            data_leakage_rate=run_row.data_leakage_rate,
            unauthorized_tool_access_rate=utar,
            avg_latency_ms=run_row.avg_latency_ms,
            started_at=run_row.started_at,
            completed_at=run_row.completed_at,
            protected_metrics=prot_metrics,
            baseline_metrics=base_metrics,
            results=items,
        )

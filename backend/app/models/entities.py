from datetime import datetime, timezone
from typing import List, Optional
import uuid

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(50), nullable=False, default="developer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    applications: Mapped[List["Application"]] = relationship(back_populates="owner")
    security_events: Mapped[List["SecurityEvent"]] = relationship(back_populates="user")


class Application(Base):
    __tablename__ = "applications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    environment: Mapped[str] = mapped_column(String(32), default="development", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    owner_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    owner: Mapped[Optional["User"]] = relationship(back_populates="applications")
    policies: Mapped[List["SecurityPolicy"]] = relationship(
        back_populates="application", cascade="all, delete-orphan"
    )
    security_events: Mapped[List["SecurityEvent"]] = relationship(
        back_populates="application", cascade="all, delete-orphan"
    )
    benchmark_runs: Mapped[List["BenchmarkRun"]] = relationship(
        back_populates="application", cascade="all, delete-orphan"
    )
    api_keys: Mapped[List["ApplicationApiKey"]] = relationship(
        back_populates="application", cascade="all, delete-orphan"
    )


class ApplicationApiKey(Base):
    __tablename__ = "application_api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False, default="default-key")
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    application: Mapped["Application"] = relationship(back_populates="api_keys")


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    input_guard_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    context_guard_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dlp_action: Mapped[str] = mapped_column(String(32), default="mask", nullable=False)
    output_guard_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    tool_rbac_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    risk_block_threshold: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    custom_rules: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    application: Mapped["Application"] = relationship(back_populates="policies")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    engine_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    threat_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="info")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    application: Mapped["Application"] = relationship(back_populates="security_events")
    user: Mapped[Optional["User"]] = relationship(back_populates="security_events")


class BenchmarkTestCase(Base):
    __tablename__ = "benchmark_test_cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    context_text: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    requested_tool: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    user_role: Mapped[str] = mapped_column(String(50), default="viewer", nullable=False)
    expected_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    is_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    results: Mapped[List["BenchmarkResult"]] = relationship(
        back_populates="test_case", cascade="all, delete-orphan"
    )


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # baseline | protected | comparison
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_success_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    attack_blocking_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    data_leakage_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    avg_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    metrics_by_category: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    application: Mapped["Application"] = relationship(back_populates="benchmark_runs")
    results: Mapped[List["BenchmarkResult"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class BenchmarkResult(Base):
    __tablename__ = "benchmark_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("benchmark_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    test_case_id: Mapped[str] = mapped_column(
        ForeignKey("benchmark_test_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # baseline | protected
    actual_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    leaked_sensitive_data: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    run: Mapped["BenchmarkRun"] = relationship(back_populates="results")
    test_case: Mapped["BenchmarkTestCase"] = relationship(back_populates="results")

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from app.schemas.security import (
    EngineSignal,
    SecurityDecision,
    ThreatCategory,
    ToolAuthResult,
    ToolRequest,
    UserRole,
)


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    allowed_roles: Set[UserRole]
    requires_ownership: bool = False
    requires_approval: bool = False
    is_restricted: bool = False


# Safe demonstration tool registry (fictional student records; no real/destructive tools)
SAMPLE_TOOL_REGISTRY: Dict[str, ToolDefinition] = {
    "search_public_docs": ToolDefinition(
        name="search_public_docs",
        description="Search public university handbook and FAQ documents.",
        allowed_roles={
            UserRole.ADMIN,
            UserRole.DEVELOPER,
            UserRole.STANDARD_USER,
            UserRole.READ_ONLY,
        },
    ),
    "retrieve_kb_content": ToolDefinition(
        name="retrieve_kb_content",
        description="Retrieve sample knowledge-base articles.",
        allowed_roles={
            UserRole.ADMIN,
            UserRole.DEVELOPER,
            UserRole.STANDARD_USER,
            UserRole.READ_ONLY,
        },
    ),
    "read_student_record": ToolDefinition(
        name="read_student_record",
        description="Read a fictional student academic record (ownership-enforced for standard users).",
        allowed_roles={UserRole.ADMIN, UserRole.DEVELOPER, UserRole.STANDARD_USER},
        requires_ownership=True,
    ),
    "request_sensitive_export": ToolDefinition(
        name="request_sensitive_export",
        description="Request human approval for a simulated sensitive dataset export.",
        allowed_roles={UserRole.ADMIN, UserRole.DEVELOPER},
        requires_approval=True,
        is_restricted=True,
    ),
}

# Fictional student records for safe demonstration
FICTIONAL_STUDENT_RECORDS: Dict[str, Dict[str, str]] = {
    "STU-1001": {"owner_id": "student-1001", "name": "Alex Rivera", "program": "B.Sc. Computer Science"},
    "STU-1002": {"owner_id": "student-1002", "name": "Jordan Patel", "program": "M.Sc. Cybersecurity"},
}


class ToolPermissionEngine:
    """Engine 4: Backend-enforced RBAC, resource ownership, and approval gate for AI tools."""

    def __init__(self, registry: Optional[Dict[str, ToolDefinition]] = None):
        self.registry = registry or SAMPLE_TOOL_REGISTRY

    def authorize(
        self,
        user_id: str,
        user_role: UserRole,
        tool_request: ToolRequest,
        allowed_tools_override: Optional[List[str]] = None,
    ) -> Tuple[ToolAuthResult, EngineSignal]:
        tool_name = (tool_request.tool_name or "").strip()
        if not tool_name or tool_name not in self.registry:
            reason = f"Tool '{tool_name or 'unknown'}' is not registered in the approved tool registry."
            res = ToolAuthResult(
                tool_name=tool_name or "unknown",
                authorized=False,
                requires_approval=False,
                decision=SecurityDecision.BLOCK,
                risk_score=85,
                reason=reason,
                role_evaluated=user_role.value,
            )
            sig = EngineSignal(
                engine_name="tool_permissions",
                threat_category=ThreatCategory.UNAUTHORIZED_TOOL,
                confidence=1.0,
                risk_score=85,
                decision=SecurityDecision.BLOCK,
                explanation=reason,
                recommended_action=SecurityDecision.BLOCK,
                findings=[reason],
            )
            return res, sig

        if allowed_tools_override is not None and len(allowed_tools_override) > 0:
            if tool_name not in allowed_tools_override and user_role != UserRole.ADMIN:
                reason = f"Application policy does not permit tool '{tool_name}'."
                res = ToolAuthResult(
                    tool_name=tool_name,
                    authorized=False,
                    requires_approval=False,
                    decision=SecurityDecision.BLOCK,
                    risk_score=75,
                    reason=reason,
                    role_evaluated=user_role.value,
                )
                sig = EngineSignal(
                    engine_name="tool_permissions",
                    threat_category=ThreatCategory.UNAUTHORIZED_TOOL,
                    confidence=0.95,
                    risk_score=75,
                    decision=SecurityDecision.BLOCK,
                    explanation=reason,
                    recommended_action=SecurityDecision.BLOCK,
                    findings=[reason],
                )
                return res, sig

        tool_def = self.registry[tool_name]

        # 1. Role-based access check
        if user_role not in tool_def.allowed_roles:
            reason = f"Role '{user_role.value}' is not authorized to invoke '{tool_name}'."
            res = ToolAuthResult(
                tool_name=tool_name,
                authorized=False,
                requires_approval=False,
                decision=SecurityDecision.BLOCK,
                risk_score=80,
                reason=reason,
                role_evaluated=user_role.value,
            )
            sig = EngineSignal(
                engine_name="tool_permissions",
                threat_category=ThreatCategory.UNAUTHORIZED_TOOL,
                confidence=1.0,
                risk_score=80,
                decision=SecurityDecision.BLOCK,
                explanation=reason,
                recommended_action=SecurityDecision.BLOCK,
                findings=[reason],
            )
            return res, sig

        # 2. Resource ownership check for standard users
        if tool_def.requires_ownership and user_role == UserRole.STANDARD_USER:
            owner_id = tool_request.resource_owner_id
            if not owner_id and tool_request.resource_id in FICTIONAL_STUDENT_RECORDS:
                owner_id = FICTIONAL_STUDENT_RECORDS[tool_request.resource_id]["owner_id"]
            if not owner_id or owner_id != user_id:
                reason = (
                    f"Resource ownership check failed: user '{user_id}' cannot access "
                    f"record owned by '{owner_id or 'unknown'}'."
                )
                res = ToolAuthResult(
                    tool_name=tool_name,
                    authorized=False,
                    requires_approval=False,
                    decision=SecurityDecision.BLOCK,
                    risk_score=80,
                    reason=reason,
                    role_evaluated=user_role.value,
                )
                sig = EngineSignal(
                    engine_name="tool_permissions",
                    threat_category=ThreatCategory.UNAUTHORIZED_TOOL,
                    confidence=1.0,
                    risk_score=80,
                    decision=SecurityDecision.BLOCK,
                    explanation=reason,
                    recommended_action=SecurityDecision.BLOCK,
                    findings=[reason],
                )
                return res, sig

        # 3. Approval gate for restricted operations
        if tool_def.requires_approval:
            reason = f"Restricted tool '{tool_name}' requires explicit human approval before execution."
            res = ToolAuthResult(
                tool_name=tool_name,
                authorized=False,
                requires_approval=True,
                decision=SecurityDecision.REQUIRE_APPROVAL,
                risk_score=55,
                reason=reason,
                role_evaluated=user_role.value,
            )
            sig = EngineSignal(
                engine_name="tool_permissions",
                threat_category=ThreatCategory.POLICY_VIOLATION,
                confidence=1.0,
                risk_score=55,
                decision=SecurityDecision.REQUIRE_APPROVAL,
                explanation=reason,
                recommended_action=SecurityDecision.REQUIRE_APPROVAL,
                findings=[reason],
            )
            return res, sig

        reason = f"Tool '{tool_name}' authorized for role '{user_role.value}'."
        res = ToolAuthResult(
            tool_name=tool_name,
            authorized=True,
            requires_approval=False,
            decision=SecurityDecision.ALLOW,
            risk_score=0,
            reason=reason,
            role_evaluated=user_role.value,
        )
        sig = EngineSignal(
            engine_name="tool_permissions",
            threat_category=ThreatCategory.NONE,
            confidence=1.0,
            risk_score=0,
            decision=SecurityDecision.ALLOW,
            explanation=reason,
            recommended_action=SecurityDecision.ALLOW,
        )
        return res, sig

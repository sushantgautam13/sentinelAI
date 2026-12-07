from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field

from app.schemas.security import ToolRequest, UserRole


class ApplicationRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    slug: Optional[str] = Field(default=None, min_length=2, max_length=120, pattern="^[a-z0-9-]+$")
    description: Optional[str] = Field(default=None, max_length=500)
    environment: str = Field(default="development", pattern="^(development|staging|production)$")


class ApplicationRegisterResponse(BaseModel):
    id: str
    name: str
    slug: str
    environment: str
    api_key: str
    key_prefix: str
    created_at: datetime
    note: str = "Store this API key securely; it will not be shown again."


class ApplicationSummary(BaseModel):
    id: str
    name: str
    slug: str
    environment: str
    is_active: bool
    created_at: datetime


class GatewayProtectedChatRequest(BaseModel):
    user_id: str = Field(default="end-user", min_length=1)
    user_role: UserRole = UserRole.STANDARD_USER
    user_message: str = Field(..., min_length=1, max_length=8000)
    conversation_history: List[Dict[str, str]] = Field(default_factory=list)
    external_context: Optional[str] = None
    requested_tools: List[ToolRequest] = Field(default_factory=list)
    model: Optional[str] = None
    timeout_seconds: Optional[float] = Field(default=None, ge=1.0, le=60.0)
    use_semantic_classifier: bool = False

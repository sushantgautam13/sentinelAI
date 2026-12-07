import logging
from sqlalchemy.orm import Session

from app.database.session import Base, SessionLocal, engine
from app.models.entities import Application, SecurityPolicy, User

logger = logging.getLogger("sentinelai.database")


def init_db() -> None:
    """Create database tables and seed default workspace entities if empty."""
    Base.metadata.create_all(bind=engine)
    db: Session = SessionLocal()
    try:
        default_user = db.query(User).filter(User.email == "admin@sentinelai.local").first()
        if not default_user:
            default_user = User(
                email="admin@sentinelai.local",
                full_name="SentinelAI Security Lead",
                role="admin",
                is_active=True,
            )
            db.add(default_user)
            db.flush()

        default_app = db.query(Application).filter(Application.slug == "default-app").first()
        if not default_app:
            default_app = Application(
                name="Default AI Application",
                slug="default-app",
                description="Primary protected LLM application workspace.",
                environment="development",
                is_active=True,
                owner_id=default_user.id,
            )
            db.add(default_app)
            db.flush()

        default_policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == default_app.id)
            .first()
        )
        if not default_policy:
            default_policy = SecurityPolicy(
                application_id=default_app.id,
                name="Standard Zero-Trust Policy",
                is_enabled=True,
                input_guard_enabled=True,
                context_guard_enabled=True,
                dlp_action="mask",
                output_guard_enabled=True,
                tool_rbac_enabled=True,
                risk_block_threshold=0.75,
                custom_rules={"blocked_patterns": [], "allowed_tools": ["search_docs", "summarize"]},
            )
            db.add(default_policy)

        db.commit()
        logger.info("Database initialized successfully.")
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

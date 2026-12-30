from sqlalchemy import Column, Integer, String, DateTime, Boolean, ForeignKey
from sqlalchemy.sql import func

from app.database import Base


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    token_hash = Column(String(64), unique=True, nullable=False)

    expires_at = Column(DateTime, nullable=False)

    is_used = Column(Boolean, default=False, nullable=False)

    is_verified = Column(Boolean, default=False, nullable=False)

    attempt_count = Column(Integer, default=0, nullable=False)

    # Password reset authorization details
    reset_token_hash = Column(
        String(64),
        unique=True,
        nullable=True
    )

    reset_token_expires_at = Column(
        DateTime,
        nullable=True
    )

    reset_token_used = Column(
        Boolean,
        default=False,
        nullable=False
    )

    created_at = Column(DateTime, server_default=func.now())
    

    
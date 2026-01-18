"""
Session Models for Bank-Grade Authentication

This module defines:
- UserSession: Tracks active user sessions with device info and refresh token family
- RefreshTokenBlacklist: Audit trail for revoked/rotated refresh tokens
"""

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Boolean,
    ForeignKey,
    Text,
    Index,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from db.base_class import Base

import uuid


class UserSession(Base):
    """
    User session model for multi-device session management.

    Each session represents a unique device/browser login and tracks:
    - Refresh token family (for rotation tracking)
    - Current refresh token hash (for reuse detection)
    - Device metadata (for security auditing)
    - Activity timestamps (for inactivity timeout)
    """

    __tablename__ = "user_sessions"

    # Primary key - UUID for unpredictability
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    # User reference
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # ========================
    # Refresh Token Tracking
    # ========================

    # Family ID groups all rotations of a refresh token
    # If reuse is detected, entire family is revoked
    refresh_token_family = Column(String(36), nullable=False, index=True)

    # SHA-256 hash of current valid refresh token
    # Used for reuse detection (old hash != new = reuse!)
    current_refresh_token_hash = Column(String(64), nullable=False)

    # Track number of rotations (useful for anomaly detection)
    rotation_count = Column(Integer, default=0)

    # ========================
    # Device Identification
    # ========================

    # Client-generated device fingerprint or UUID
    device_id = Column(String(64), nullable=True)

    # Full User-Agent string
    user_agent = Column(Text, nullable=True)

    # Client IP address (IPv6 compatible)
    ip_address = Column(String(45), nullable=True)

    # Human-readable device name (e.g., "Chrome on Windows")
    device_name = Column(String(255), nullable=True)

    # ========================
    # Timestamps
    # ========================

    created_at    = Column(DateTime(timezone=True), server_default=func.now())
    last_activity = Column(DateTime(timezone=True), server_default=func.now())
    expires_at    = Column(DateTime(timezone=True), nullable=False)

    # ========================
    # Session Status
    # ========================

    is_active = Column(Boolean, default=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    # Reason for revocation: logout, token_reuse, admin_revoke, expired, idle_timeout
    revocation_reason = Column(String(50), nullable=True)

    # ========================
    # Relationships
    # ========================

    user = relationship("User", backref="user_sessions")

    # ========================
    # Indexes for Performance
    # ========================

    __table_args__ = (
        Index("idx_sessions_user_active", "user_id", "is_active"),
        Index("idx_sessions_family", "refresh_token_family"),
        Index("idx_sessions_expires", "expires_at"),
    )

    def __repr__(self):
        return f"<UserSession(id={self.id}, user_id={self.user_id}, active={self.is_active})>"


class RefreshTokenBlacklist(Base):
    """
    Refresh token blacklist for audit trail.

    Stores revoked refresh tokens for:
    - Rotation tracking (old tokens are blacklisted)
    - Logout (all tokens are blacklisted)
    - Compromise detection (entire family is blacklisted)

    Note: Primary blacklist check is via Redis for performance.
    This table is for auditing and fallback.
    """

    __tablename__ = "refresh_token_blacklist"

    id = Column(Integer, primary_key=True, autoincrement=True)

    # SHA-256 hash of the revoked token (never store raw tokens!)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)

    # Family ID for bulk revocation queries
    family_id = Column(String(36), nullable=False, index=True)

    # User reference for audit queries
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Reason: rotated, logout, token_reuse, admin_revoke, compromised
    reason = Column(String(50), nullable=False)

    # Timestamps
    blacklisted_at = Column(DateTime(timezone=True), server_default=func.now())

    # Token's original expiry (for cleanup job)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    def __repr__(self):
        return f"<RefreshTokenBlacklist(hash={self.token_hash[:8]}..., reason={self.reason})>"

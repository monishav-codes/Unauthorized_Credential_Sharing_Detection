
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey
from sqlalchemy.sql import func

from app.database import Base


class PredictionHistory(Base):
    __tablename__ = "prediction_history"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    session_overlap_minutes = Column(Float, nullable=False)
    vpn_usage_probability = Column(Float, nullable=False)
    concurrent_stream_count = Column(Float, nullable=False)
    travel_pattern_score = Column(Float, nullable=False)
    ip_reputation_score = Column(Float, nullable=False)
    unique_ip_count_30d = Column(Float, nullable=False)
    peak_concurrent_streams_30d = Column(Float, nullable=False)
    geo_dispersion_km = Column(Float, nullable=False)

    prediction = Column(Integer, nullable=False)
    result = Column(String(50), nullable=False)
    probability = Column(Float, nullable=False)
    threshold = Column(Float, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

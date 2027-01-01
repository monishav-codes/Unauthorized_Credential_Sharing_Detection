from pydantic import BaseModel


# Input schema
class AccountData(BaseModel):
    session_overlap_minutes: float
    vpn_usage_probability: float
    concurrent_stream_count: float
    travel_pattern_score: float
    ip_reputation_score: float
    unique_ip_count_30d: float
    peak_concurrent_streams_30d: float
    geo_dispersion_km: float
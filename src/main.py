
import os
import joblib
import pandas as pd

from fastapi import FastAPI
from pydantic import BaseModel

# Initialize FastAPI
app = FastAPI(
    title="Unauthorized Credential Sharing Detection API",
    description="API for detecting unauthorized credential sharing using Machine Learning",
    version="1.0"
)

# Project paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, "models\Final_model")

# Load trained model and supporting files
model = joblib.load(os.path.join(MODEL_DIR, "best_model.pkl"))
threshold = joblib.load(
    os.path.join(MODEL_DIR, "classification_threshold.pkl")
)
selected_features = joblib.load(
    os.path.join(MODEL_DIR, "selected_features.pkl")
)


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


# Home endpoint
@app.get("/")
def home():
    return {
        "message": "Unauthorized Credential Sharing Detection API is running"
    }


# Health endpoint
@app.get("/health")
def health():
    return {
        "status": "healthy",
        "model_loaded": model is not None
    }


# Prediction endpoint
@app.post("/predict")
def predict(data: AccountData):

    input_data = pd.DataFrame(
        [data.model_dump()],
        columns=selected_features
    )

    probability = float(model.predict_proba(input_data)[0][1])

    prediction = int(probability >= threshold)

    if prediction == 1:
        result = "Unauthorized Credential Sharing Detected"
    else:
        result = "Normal Account"

    return {
        "prediction": prediction,
        "result": result,
        "probability": round(probability, 4),
        "threshold": threshold
    }

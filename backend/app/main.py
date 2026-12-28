
import os
import joblib
import pandas as pd

from fastapi import FastAPI
from pydantic import BaseModel
from app.database import engine, Base
from app.models.user import User
from app.routers.auth import router as auth_router
from app.models.password_reset import PasswordResetToken


# Create database tables
Base.metadata.create_all(bind=engine)


# Initialize FastAPI
app = FastAPI(
    title="Unauthorized Credential Sharing Detection API",
    description="API for detecting unauthorized credential sharing using Machine Learning",
    version="1.0"
)


# Include authentication router
app.include_router(auth_router)

# Project paths
PROJECT_ROOT = os.path.dirname(
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )
)

MODEL_DIR = os.path.join(PROJECT_ROOT, "models", "Final_model")

# Load trained model and supporting files
model = joblib.load(
    os.path.join(MODEL_DIR, "best_model.pkl")
)

threshold = float(joblib.load(
    os.path.join(MODEL_DIR, "classification_threshold.pkl")
))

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


# 1. Home endpoint
@app.get("/")
def home():
    return {
        "message": "Unauthorized Credential Sharing Detection API is running",
        "status": "success"
    }


# 2. Health endpoint
@app.get("/health")
def health():
    return {
        "status": "healthy",
        "model_loaded": model is not None,
        "features_loaded": selected_features is not None
    }


# 3. Model information endpoint
@app.get("/model-info")
def model_info():
    return {
        "model_name": "Tuned Logistic Regression",
        "model_version": "1.0",
        "model_type": "Logistic Regression",
        "classification_threshold": threshold,
        "number_of_features": len(selected_features),
        "selected_features": selected_features
    }


# 4. Prediction endpoint
@app.post("/predict")
def predict(data: AccountData):

    input_data = pd.DataFrame(
        [data.model_dump()],
        columns=selected_features
    )

    probability = float(
        model.predict_proba(input_data)[0][1]
    )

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

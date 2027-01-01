
from fastapi import FastAPI
from app.database import engine, Base
from app.models.user import User
from app.routers.auth import router as auth_router
from app.models.password_reset import PasswordResetToken
from app.routers.users import router as users_router
from app.models.prediction_history import PredictionHistory

from app.services.prediction_service import (
    model,
    threshold,
    selected_features,
    
)
from app.routers.predictions import router as prediction_router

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
app.include_router(prediction_router)
app.include_router(users_router)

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



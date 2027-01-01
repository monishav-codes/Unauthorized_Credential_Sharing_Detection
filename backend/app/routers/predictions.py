
from fastapi import APIRouter

from app.schemas.predictions import AccountData
from app.services.prediction_service import make_prediction


router = APIRouter(
    prefix="",
    tags=["Predictions"]
)


@router.post("/predict")
def predict(data: AccountData):
    return make_prediction(data)

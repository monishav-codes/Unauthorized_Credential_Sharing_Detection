
import os
import joblib
import pandas as pd


# Locate the project root directory
PROJECT_ROOT = os.path.dirname(
    os.path.dirname(
        os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
    )
)

MODEL_DIR = os.path.join(
    PROJECT_ROOT,
    "models",
    "Final_model"
)


# Load trained model and supporting files
model = joblib.load(
    os.path.join(MODEL_DIR, "best_model.pkl")
)

threshold = float(
    joblib.load(
        os.path.join(MODEL_DIR, "classification_threshold.pkl")
    )
)

selected_features = joblib.load(
    os.path.join(MODEL_DIR, "selected_features.pkl")
)


# Prediction function
def make_prediction(data):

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

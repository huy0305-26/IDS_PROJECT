from pathlib import Path
from typing import Iterable, List, Optional, Sequence

import pandas as pd


TARGET_COLUMN = "attack_cat"
DROP_COLUMNS = ["id", "label", TARGET_COLUMN]

HIGH_RISK_CLASSES = {"DoS", "Exploits", "Generic", "Worms", "Shellcode", "Backdoors", "Backdoor"}
MEDIUM_RISK_CLASSES = {"Reconnaissance", "Fuzzers", "Analysis"}


def clean_attack_cat(values):
    """Normalize UNSW-NB15 attack labels for multiclass classification."""
    if isinstance(values, pd.Series):
        cleaned = values.fillna("Normal").astype(str).str.strip()
        cleaned = cleaned.replace({"": "Normal", "nan": "Normal", "None": "Normal"})
        return cleaned.replace({"Backdoor": "Backdoors"})

    if pd.isna(values):
        return "Normal"

    value = str(values).strip()
    if value == "" or value.lower() == "nan":
        return "Normal"
    if value == "Backdoor":
        return "Backdoors"
    return value


def get_risk_level(predicted_class: str) -> str:
    """Map a predicted attack category to a demo-friendly risk level."""
    label = clean_attack_cat(predicted_class)
    if label == "Normal":
        return "Safe"
    if label in HIGH_RISK_CLASSES:
        return "High"
    if label in MEDIUM_RISK_CLASSES:
        return "Medium"
    return "Unknown"


def ensure_directories(project_root: Optional[Path] = None) -> None:
    """Create project folders used by training, evaluation, and exporting."""
    root = project_root or Path.cwd()
    for folder in ("data", "models", "results"):
        (root / folder).mkdir(parents=True, exist_ok=True)


def get_feature_columns(df: pd.DataFrame) -> List[str]:
    """Return feature columns after removing id, binary label, and target label."""
    feature_columns = [col for col in df.columns if col not in DROP_COLUMNS]
    if not feature_columns:
        raise ValueError("No feature columns found after removing id, label, and attack_cat.")
    return feature_columns


def validate_input_csv(
    df: pd.DataFrame,
    required_columns: Optional[Sequence[str]] = None,
) -> None:
    """Validate a CSV before prediction or evaluation."""
    if df.empty:
        raise ValueError("Input CSV is empty.")

    if required_columns is None:
        return

    missing_columns = [col for col in required_columns if col not in df.columns]
    if missing_columns:
        preview = ", ".join(missing_columns[:12])
        if len(missing_columns) > 12:
            preview += f", ... ({len(missing_columns)} missing columns total)"
        raise ValueError(f"Input CSV is missing required feature columns: {preview}")


def get_model_feature_columns(model) -> List[str]:
    """Read the fitted feature schema saved with the sklearn pipeline."""
    if hasattr(model, "feature_columns_"):
        return list(model.feature_columns_)
    if hasattr(model, "feature_names_in_"):
        return list(model.feature_names_in_)
    raise ValueError(
        "The loaded model does not contain feature metadata. "
        "Please retrain it using src/train_model.py."
    )


def dataframe_without_target_columns(df: pd.DataFrame, feature_columns: Iterable[str]) -> pd.DataFrame:
    """Return X in the exact feature order used during training."""
    return df.loc[:, list(feature_columns)].copy()

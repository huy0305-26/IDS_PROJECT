from pathlib import Path
from typing import Optional

import joblib
import pandas as pd

try:
    from .ids_features import activities_to_alerts, extract_activities_from_pcap_fast, merge_alerts
except ImportError:
    from ids_features import activities_to_alerts, extract_activities_from_pcap_fast, merge_alerts


DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "ids_pyshark_random_forest.joblib"


def load_model(model_path=DEFAULT_MODEL_PATH):
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(f"Model file not found: {path}")
    return joblib.load(path)


def predict_pcap(model, pcap_path, max_packets: Optional[int] = None, max_activities: Optional[int] = None) -> pd.DataFrame:
    activities = extract_activities_from_pcap_fast(
        pcap_path,
        max_packets=max_packets,
        max_activities=max_activities,
    )
    alerts = activities_to_alerts(model, activities)
    return pd.DataFrame(merge_alerts(alerts))

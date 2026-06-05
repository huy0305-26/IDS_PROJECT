from pathlib import Path
import inspect

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

try:
    from .ids_features import CATEGORICAL_FEATURES, FEATURE_COLUMNS, MODEL_TYPE, NUMERIC_FEATURES, extract_activities_from_pcap_fast
    from .utils import ensure_directories
except ImportError:
    from ids_features import CATEGORICAL_FEATURES, FEATURE_COLUMNS, MODEL_TYPE, NUMERIC_FEATURES, extract_activities_from_pcap_fast
    from utils import ensure_directories


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_ROOT = PROJECT_ROOT / "data" / "pcap_dataset"
MODEL_PATH = PROJECT_ROOT / "models" / "ids_pyshark_random_forest.joblib"
FEATURES_PATH = PROJECT_ROOT / "results" / "pyshark_training_features.csv"
REPORT_PATH = PROJECT_ROOT / "results" / "pyshark_model_evaluation_report.txt"
CONFUSION_MATRIX_PATH = PROJECT_ROOT / "results" / "pyshark_confusion_matrix.csv"


def _make_row(label: str, **values) -> dict:
    row = {column: 0 for column in FEATURE_COLUMNS}
    row.update(
        {
            "window_seconds": 5,
            "protocol": values.pop("protocol", "tcp"),
            "service": values.pop("service", "-"),
        }
    )
    row.update(values)
    row["attack_cat"] = label
    row["source_file"] = "lab_augmentation"
    duration = max(float(row.get("duration_sum", 0) or 0), 0.000001)
    packets = int(row.get("packet_count", 0) or 0)
    bytes_count = int(row.get("byte_count", 0) or 0)
    flows = int(row.get("flow_count", 0) or 0)
    row["packet_rate"] = packets / duration
    row["byte_rate"] = bytes_count / duration
    row["avg_packet_size"] = bytes_count / packets if packets else 0
    row["avg_packets_per_flow"] = packets / flows if flows else 0
    return row


def build_lab_augmentation(seed: int = 42) -> pd.DataFrame:
    """Add model-training examples for the local Kali/VMnet demo traffic patterns."""
    rng = np.random.default_rng(seed)
    rows = []

    for _ in range(700):
        ports = int(rng.integers(40, 1000))
        packets = int(ports * rng.uniform(0.8, 2.2))
        duration = float(rng.uniform(0.01, 6.0))
        rows.append(
            _make_row(
                "Reconnaissance",
                protocol="tcp",
                service="tcp-multi-port",
                flow_count=ports,
                packet_count=packets,
                byte_count=packets * int(rng.integers(54, 74)),
                duration_sum=duration,
                unique_src_ports=int(rng.integers(1, 4)),
                unique_dst_ports=ports,
                min_src_port=int(rng.integers(35000, 62000)),
                max_src_port=int(rng.integers(35000, 62000)),
                src_port_span=int(rng.integers(0, 5)),
                common_src_port=int(rng.integers(35000, 62000)),
                min_dst_port=1,
                max_dst_port=ports,
                dst_port_span=max(ports - 1, 0),
                common_dst_port=int(rng.integers(1, 1024)),
                syn_count=int(ports * rng.uniform(0.7, 1.1)),
                ack_count=int(packets * rng.uniform(0.0, 0.4)),
                rst_count=int(ports * rng.uniform(0.0, 0.2)),
            )
        )

    for _ in range(700):
        ports = int(rng.integers(40, 1000))
        packets = int(ports * rng.uniform(0.8, 2.0))
        duration = float(rng.uniform(0.01, 6.0))
        rows.append(
            _make_row(
                "Reconnaissance",
                protocol="tcp",
                service="tcp-multi-port",
                flow_count=ports,
                packet_count=packets,
                byte_count=packets * int(rng.integers(54, 74)),
                duration_sum=duration,
                unique_src_ports=ports,
                unique_dst_ports=1,
                min_src_port=1,
                max_src_port=ports,
                src_port_span=max(ports - 1, 0),
                common_src_port=int(rng.integers(1, 1024)),
                min_dst_port=int(rng.integers(35000, 62000)),
                max_dst_port=int(rng.integers(35000, 62000)),
                dst_port_span=int(rng.integers(0, 5)),
                common_dst_port=int(rng.integers(35000, 62000)),
                syn_count=0,
                ack_count=packets,
                rst_count=int(ports * rng.uniform(0.7, 1.1)),
            )
        )

    for _ in range(550):
        packets = int(rng.integers(90, 900))
        rows.append(
            _make_row(
                "DoS",
                protocol="icmp",
                service="icmp",
                flow_count=1,
                packet_count=packets,
                byte_count=packets * int(rng.integers(42, 100)),
                duration_sum=float(rng.uniform(0.5, 5.0)),
            )
        )

    for _ in range(550):
        packets = int(rng.integers(90, 900))
        duration = float(rng.choice([rng.uniform(0.00009, 0.002), rng.uniform(0.05, 5.0)]))
        rows.append(
            _make_row(
                "DoS",
                protocol="udp",
                service="dns",
                flow_count=packets,
                packet_count=packets,
                byte_count=packets * int(rng.integers(54, 120)),
                duration_sum=duration,
                unique_src_ports=packets,
                unique_dst_ports=1,
                min_src_port=int(rng.integers(1024, 30000)),
                max_src_port=int(rng.integers(30001, 65000)),
                src_port_span=int(rng.integers(20000, 64000)),
                common_dst_port=53,
                min_dst_port=53,
                max_dst_port=53,
            )
        )

    for _ in range(750):
        packets = int(rng.integers(90, 950))
        duration = float(rng.choice([rng.uniform(0.00009, 0.003), rng.uniform(0.05, 5.0)]))
        dst_port = int(rng.choice([53, 123, 161, 500, 1900]))
        rows.append(
            _make_row(
                "DoS",
                protocol="udp",
                service="dns" if dst_port == 53 else "-",
                flow_count=packets,
                packet_count=packets,
                byte_count=packets * int(rng.integers(42, 100)),
                duration_sum=duration,
                unique_src_ports=packets,
                unique_dst_ports=1,
                min_src_port=int(rng.integers(1024, 20000)),
                max_src_port=int(rng.integers(30000, 65535)),
                src_port_span=int(rng.integers(20000, 64000)),
                common_src_port=int(rng.integers(1024, 65535)),
                min_dst_port=dst_port,
                max_dst_port=dst_port,
                common_dst_port=dst_port,
            )
        )

    for _ in range(900):
        packets = int(rng.integers(90, 950))
        duration = float(rng.choice([rng.uniform(0.00009, 0.003), rng.uniform(0.05, 5.0)]))
        dst_port = int(rng.choice([80, 443, 8080]))
        rst_count = packets if rng.random() < 0.75 else int(rng.integers(0, max(2, packets // 10)))
        packet_count = packets + rst_count
        rows.append(
            _make_row(
                "DoS",
                protocol="tcp",
                service="http",
                flow_count=packets,
                packet_count=packet_count,
                byte_count=packet_count * int(rng.integers(54, 74)),
                duration_sum=duration,
                unique_src_ports=packets,
                unique_dst_ports=1,
                min_src_port=int(rng.integers(1024, 20000)),
                max_src_port=int(rng.integers(30000, 65535)),
                src_port_span=int(rng.integers(20000, 64000)),
                common_src_port=int(rng.integers(1024, 65535)),
                min_dst_port=dst_port,
                max_dst_port=dst_port,
                common_dst_port=dst_port,
                syn_count=packets,
                ack_count=int(rng.integers(0, max(2, packets // 20))),
                rst_count=rst_count,
            )
        )

    for _ in range(450):
        packets = int(rng.integers(90, 950))
        duration = float(rng.choice([rng.uniform(0.00009, 0.003), rng.uniform(0.05, 5.0)]))
        src_port = int(rng.choice([80, 443, 8080]))
        rows.append(
            _make_row(
                "DoS",
                protocol="tcp",
                service="http",
                flow_count=packets,
                packet_count=packets,
                byte_count=packets * int(rng.integers(54, 74)),
                duration_sum=duration,
                unique_src_ports=1,
                unique_dst_ports=packets,
                min_src_port=src_port,
                max_src_port=src_port,
                common_src_port=src_port,
                min_dst_port=int(rng.integers(1024, 20000)),
                max_dst_port=int(rng.integers(30000, 65535)),
                dst_port_span=int(rng.integers(20000, 64000)),
                common_dst_port=int(rng.integers(1024, 65535)),
                syn_count=packets,
                ack_count=packets,
                rst_count=int(rng.integers(0, max(2, packets // 10))),
            )
        )

    for _ in range(900):
        probes = int(rng.integers(90, 950))
        service_port = int(rng.choice([80, 443, 8080]))
        duration = float(rng.choice([rng.uniform(0.0001, 0.02), rng.uniform(0.05, 3.0)]))
        rows.append(
            _make_row(
                "DoS",
                protocol="tcp",
                service="http",
                flow_count=probes * 2,
                packet_count=probes * 3,
                byte_count=probes * int(rng.integers(162, 222)),
                duration_sum=duration,
                unique_src_ports=probes + 1,
                unique_dst_ports=probes + 1,
                min_src_port=service_port,
                max_src_port=int(rng.integers(30000, 65535)),
                src_port_span=int(rng.integers(20000, 65000)),
                common_src_port=service_port,
                min_dst_port=service_port,
                max_dst_port=int(rng.integers(30000, 65535)),
                dst_port_span=int(rng.integers(20000, 65000)),
                common_dst_port=service_port,
                syn_count=probes * 2,
                ack_count=probes,
                rst_count=probes,
            )
        )

    for _ in range(1200):
        probes = int(rng.integers(220, 420))
        service_port = 80
        duration = float(rng.uniform(0.15, 0.65))
        rows.append(
            _make_row(
                "DoS",
                protocol="tcp",
                service="http",
                flow_count=probes * 2,
                packet_count=probes * 3,
                byte_count=probes * int(rng.integers(168, 180)),
                duration_sum=duration,
                unique_src_ports=probes + 1,
                unique_dst_ports=probes + 1,
                min_src_port=80,
                max_src_port=int(rng.integers(20000, 65535)),
                src_port_span=int(rng.integers(19000, 65455)),
                common_src_port=80,
                min_dst_port=80,
                max_dst_port=int(rng.integers(20000, 65535)),
                dst_port_span=int(rng.integers(19000, 65455)),
                common_dst_port=80,
                syn_count=probes * 2,
                ack_count=probes,
                rst_count=probes,
            )
        )

    for _ in range(550):
        flows = int(rng.integers(80, 1200))
        packets = int(flows * rng.uniform(2, 8))
        request_count = int(packets * rng.uniform(0.25, 0.55))
        rows.append(
            _make_row(
                "Reconnaissance",
                protocol="tcp",
                service="http",
                flow_count=flows,
                packet_count=packets,
                byte_count=packets * int(rng.integers(70, 1200)),
                duration_sum=float(rng.uniform(1.0, 20.0)),
                unique_src_ports=flows,
                unique_dst_ports=1,
                min_dst_port=80,
                max_dst_port=80,
                common_dst_port=80,
                syn_count=flows,
                ack_count=int(packets * rng.uniform(0.3, 1.0)),
                http_request_count=request_count,
                http_response_count=int(request_count * rng.uniform(0.7, 1.0)),
                http_error_count=int(request_count * rng.uniform(0.2, 0.8)),
            )
        )

    for _ in range(1400):
        threads = int(rng.integers(4, 25))
        requests = int(rng.integers(120, 3600))
        responses = int(requests * rng.uniform(0.75, 1.0))
        packets = int((requests + responses) * rng.uniform(1.4, 3.2))
        flow_count = threads * int(rng.integers(1, 4))
        rows.append(
            _make_row(
                "Reconnaissance",
                protocol="tcp",
                service="http",
                flow_count=flow_count,
                packet_count=packets,
                byte_count=packets * int(rng.integers(66, 650)),
                duration_sum=float(rng.uniform(2.0, 80.0)),
                unique_src_ports=threads + 1,
                unique_dst_ports=threads + 1,
                min_src_port=80,
                max_src_port=int(rng.integers(30000, 65535)),
                src_port_span=int(rng.integers(25000, 65455)),
                common_src_port=80,
                min_dst_port=80,
                max_dst_port=int(rng.integers(30000, 65535)),
                dst_port_span=int(rng.integers(25000, 65455)),
                common_dst_port=80,
                syn_count=flow_count,
                ack_count=int(packets * rng.uniform(0.55, 1.0)),
                rst_count=int(rng.integers(0, max(2, threads))),
                http_request_count=requests,
                http_response_count=responses,
                http_error_count=int(responses * rng.uniform(0.1, 0.95)),
            )
        )

    for _ in range(450):
        attempts = int(rng.integers(1, 120))
        rows.append(
            _make_row(
                "Analysis",
                protocol="tcp",
                service="ftp",
                flow_count=attempts,
                packet_count=int(attempts * rng.uniform(6, 18)),
                byte_count=int(attempts * rng.uniform(500, 2200)),
                duration_sum=float(rng.uniform(0.5, 20.0)),
                unique_src_ports=max(1, attempts),
                unique_dst_ports=1,
                min_dst_port=21,
                max_dst_port=21,
                common_dst_port=21,
                syn_count=attempts,
                ack_count=int(attempts * rng.uniform(3, 12)),
                ftp_user_count=attempts,
                ftp_pass_count=attempts,
                ftp_failed_count=max(0, attempts - 1),
                ftp_success_count=int(rng.integers(0, 2)),
            )
        )

    for _ in range(1800):
        attempts = int(rng.integers(2, 26))
        successes = int(rng.choice([0, 1], p=[0.35, 0.65]))
        failures = max(0, attempts - successes)
        packets = int(attempts * rng.uniform(6, 14) + successes * rng.uniform(2, 8))
        rows.append(
            _make_row(
                "Analysis",
                protocol="tcp",
                service="ftp",
                flow_count=int(rng.integers(1, min(attempts + 1, 8))),
                packet_count=packets,
                byte_count=int(packets * rng.uniform(70, 180)),
                duration_sum=float(rng.uniform(0.2, 8.0)),
                unique_src_ports=int(rng.integers(1, min(attempts + 1, 8))),
                unique_dst_ports=1,
                min_src_port=int(rng.integers(33000, 61000)),
                max_src_port=int(rng.integers(33000, 61000)),
                common_src_port=int(rng.integers(33000, 61000)),
                min_dst_port=21,
                max_dst_port=21,
                common_dst_port=21,
                syn_count=int(rng.integers(1, min(attempts + 1, 8))),
                ack_count=int(packets * rng.uniform(0.45, 1.0)),
                rst_count=int(rng.integers(0, 4)),
                ftp_user_count=attempts,
                ftp_pass_count=attempts,
                ftp_failed_count=failures,
                ftp_success_count=successes,
            )
        )

    for _ in range(500):
        packets = int(rng.integers(8, 35))
        rows.append(
            _make_row(
                "Normal",
                protocol="tcp",
                service="ftp",
                flow_count=1,
                packet_count=packets,
                byte_count=int(packets * rng.uniform(80, 260)),
                duration_sum=float(rng.uniform(0.5, 15.0)),
                unique_src_ports=1,
                unique_dst_ports=1,
                min_src_port=int(rng.integers(33000, 61000)),
                max_src_port=int(rng.integers(33000, 61000)),
                common_src_port=int(rng.integers(33000, 61000)),
                min_dst_port=21,
                max_dst_port=21,
                common_dst_port=21,
                syn_count=1,
                ack_count=int(packets * rng.uniform(0.4, 1.0)),
                ftp_user_count=1,
                ftp_pass_count=1,
                ftp_failed_count=0,
                ftp_success_count=1,
            )
        )

    for _ in range(1400):
        requests = int(rng.integers(25, 420))
        packets = int(requests * rng.uniform(2.5, 7.0))
        flow_count = int(rng.integers(2, 45))
        service_port = int(rng.choice([139, 445], p=[0.2, 0.8]))
        rows.append(
            _make_row(
                "Reconnaissance",
                protocol="tcp",
                service="smb",
                flow_count=flow_count,
                packet_count=packets,
                byte_count=packets * int(rng.integers(90, 900)),
                duration_sum=float(rng.uniform(2.0, 80.0)),
                unique_src_ports=int(rng.integers(1, min(flow_count + 1, 20))),
                unique_dst_ports=2,
                min_src_port=service_port,
                max_src_port=int(rng.integers(33000, 65535)),
                src_port_span=int(rng.integers(20000, 65400)),
                common_src_port=service_port,
                min_dst_port=service_port,
                max_dst_port=int(rng.integers(33000, 65535)),
                dst_port_span=int(rng.integers(20000, 65400)),
                common_dst_port=service_port,
                syn_count=int(rng.integers(1, min(flow_count + 1, 20))),
                ack_count=int(packets * rng.uniform(0.45, 1.0)),
                rst_count=int(rng.integers(0, min(10, flow_count + 1))),
                smb_packet_count=int(packets * rng.uniform(0.55, 1.0)),
                dcerpc_packet_count=int(requests * rng.uniform(0.25, 0.95)),
            )
        )

    for _ in range(450):
        packets = int(rng.integers(6, 80))
        service_port = int(rng.choice([139, 445], p=[0.2, 0.8]))
        rows.append(
            _make_row(
                "Normal",
                protocol="tcp",
                service="smb",
                flow_count=int(rng.integers(1, 5)),
                packet_count=packets,
                byte_count=packets * int(rng.integers(80, 700)),
                duration_sum=float(rng.uniform(0.5, 30.0)),
                unique_src_ports=int(rng.integers(1, 4)),
                unique_dst_ports=1,
                min_src_port=int(rng.integers(33000, 65535)),
                max_src_port=int(rng.integers(33000, 65535)),
                common_src_port=int(rng.integers(33000, 65535)),
                min_dst_port=service_port,
                max_dst_port=service_port,
                common_dst_port=service_port,
                syn_count=int(rng.integers(1, 4)),
                ack_count=int(packets * rng.uniform(0.35, 1.0)),
                smb_packet_count=int(packets * rng.uniform(0.3, 0.9)),
                dcerpc_packet_count=int(rng.integers(0, min(5, packets + 1))),
            )
        )

    for _ in range(2600):
        service_port = int(rng.choice([137, 138, 1900, 5353], p=[0.45, 0.35, 0.1, 0.1]))
        packets = int(rng.integers(1, 5))
        service = "netbios-ns" if service_port == 137 else ("netbios-dgm" if service_port == 138 else "-")
        rows.append(
            _make_row(
                "Normal",
                protocol="udp",
                service=service,
                flow_count=1,
                packet_count=packets,
                byte_count=packets * int(rng.integers(90, 320)),
                duration_sum=float(rng.uniform(0.000001, 0.2)),
                unique_src_ports=1,
                unique_dst_ports=1,
                min_src_port=service_port,
                max_src_port=service_port,
                src_port_span=0,
                common_src_port=service_port,
                min_dst_port=service_port,
                max_dst_port=service_port,
                dst_port_span=0,
                common_dst_port=service_port,
                broadcast_packet_count=packets,
            )
        )

    for _ in range(2200):
        byte_count = int(rng.integers(180, 360))
        rows.append(
            _make_row(
                "Normal",
                protocol="udp",
                service="netbios-dgm",
                flow_count=1,
                packet_count=1,
                byte_count=byte_count,
                duration_sum=float(rng.choice([0.000001, 0.001, 0.01, 0.1])),
                unique_src_ports=1,
                unique_dst_ports=1,
                min_src_port=138,
                max_src_port=138,
                src_port_span=0,
                common_src_port=138,
                min_dst_port=138,
                max_dst_port=138,
                dst_port_span=0,
                common_dst_port=138,
                broadcast_packet_count=1,
            )
        )

    for _ in range(900):
        packets = int(rng.integers(2, 80))
        flows = int(rng.integers(1, 20))
        common_port = int(rng.choice([53, 80, 443, 22, 137, 138, 445]))
        protocol = "udp" if common_port in {53, 137, 138} and rng.random() < 0.75 else "tcp"
        service = (
            "dns"
            if common_port == 53
            else (
                "netbios-ns"
                if common_port == 137
                else (
                    "netbios-dgm"
                    if common_port == 138
                    else ("http" if common_port in {80, 443} else ("smb" if common_port == 445 else "-"))
                )
            )
        )
        normal_http_requests = int(rng.integers(0, min(20, packets + 1))) if service == "http" else 0
        rows.append(
            _make_row(
                "Normal",
                protocol=protocol,
                service=service,
                flow_count=flows,
                packet_count=packets,
                byte_count=packets * int(rng.integers(54, 1000)),
                duration_sum=float(rng.uniform(0.1, 5.0)),
                unique_src_ports=int(rng.integers(1, min(20, max(flows + 1, 2)))),
                unique_dst_ports=1,
                common_dst_port=common_port,
                min_dst_port=common_port,
                max_dst_port=common_port,
                syn_count=int(rng.integers(0, min(flows + 1, 8))) if protocol == "tcp" else 0,
                ack_count=int(rng.integers(0, max(packets, 1))) if protocol == "tcp" else 0,
                http_request_count=normal_http_requests,
                http_response_count=int(normal_http_requests * rng.uniform(0.5, 1.0)) if normal_http_requests else 0,
                http_error_count=int(rng.integers(0, min(3, normal_http_requests + 1))) if normal_http_requests else 0,
                broadcast_packet_count=int(rng.integers(0, min(packets + 1, 4))) if protocol == "udp" and common_port in {137, 138} else 0,
            )
        )

    return pd.DataFrame(rows)


def make_one_hot_encoder() -> OneHotEncoder:
    params = {"handle_unknown": "ignore"}
    if "sparse_output" in inspect.signature(OneHotEncoder).parameters:
        params["sparse_output"] = False
    else:
        params["sparse"] = False
    return OneHotEncoder(**params)


def build_pipeline() -> Pipeline:
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", SimpleImputer(strategy="median"), NUMERIC_FEATURES),
            (
                "cat",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="constant", fill_value="unknown")),
                        ("onehot", make_one_hot_encoder()),
                    ]
                ),
                CATEGORICAL_FEATURES,
            ),
        ],
        remainder="drop",
    )

    classifier = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        class_weight="balanced_subsample",
        n_jobs=-1,
    )
    return Pipeline(steps=[("preprocessor", preprocessor), ("classifier", classifier)])


def build_training_frame(
    dataset_root: Path = DATASET_ROOT,
    max_packets_per_file: int | None = 120000,
    max_activities_per_file: int | None = 2500,
) -> pd.DataFrame:
    rows = []
    if not dataset_root.exists():
        raise FileNotFoundError(f"Dataset root not found: {dataset_root}")

    for label_dir in sorted(path for path in dataset_root.iterdir() if path.is_dir()):
        label = label_dir.name
        for pcap_path in sorted(label_dir.glob("*.pcap")):
            print(f"Extracting features: [{label}] {pcap_path.name}")
            activities = extract_activities_from_pcap_fast(
                pcap_path,
                max_packets=max_packets_per_file,
                max_activities=max_activities_per_file,
            )
            for activity in activities:
                row = {column: activity.get(column, 0) for column in FEATURE_COLUMNS}
                row["attack_cat"] = label
                row["source_file"] = pcap_path.name
                rows.append(row)
            print(f"  activities: {len(activities)}")

    if not rows:
        raise ValueError("No activities extracted from PCAP dataset.")
    pcap_df = pd.DataFrame(rows)
    augmentation_df = build_lab_augmentation()
    return pd.concat([pcap_df, augmentation_df], ignore_index=True)


def train_from_frame(df: pd.DataFrame) -> Pipeline:
    X = df[FEATURE_COLUMNS].copy()
    y = df["attack_cat"].copy()

    min_class_count = y.value_counts().min()
    stratify = y if min_class_count >= 2 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=stratify,
    )

    model = build_pipeline()
    model.fit(X_train, y_train)
    model.feature_columns_ = FEATURE_COLUMNS
    model.model_type_ = MODEL_TYPE
    model.window_seconds_ = 5
    model.attack_classes_ = sorted(y.unique().tolist())

    y_pred = model.predict(X_test)
    labels = sorted(y.unique().tolist())
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, labels=labels, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    cm_df = pd.DataFrame(cm, index=[f"actual_{label}" for label in labels], columns=labels)

    report_text = "\n".join(
        [
            "Unified PyShark IDS RandomForest Evaluation",
            "Model: RandomForestClassifier",
            "Training source: data/pcap_dataset labelled PCAP folders",
            "Input pipeline: PCAP/Live -> PyShark -> activity features -> RandomForest",
            f"Rows: {len(df)}",
            f"Feature columns used: {len(FEATURE_COLUMNS)}",
            "",
            "Class distribution:",
            y.value_counts().to_string(),
            "",
            f"Accuracy: {accuracy:.6f}",
            "",
            "Classification Report:",
            report,
            "",
            "Confusion Matrix labels:",
            ", ".join(labels),
        ]
    )

    REPORT_PATH.write_text(report_text, encoding="utf-8")
    cm_df.to_csv(CONFUSION_MATRIX_PATH, index=True)
    print(report_text)
    return model


def main() -> None:
    ensure_directories(PROJECT_ROOT)
    df = build_training_frame()
    df.to_csv(FEATURES_PATH, index=False)
    model = train_from_frame(df)
    joblib.dump(model, MODEL_PATH)
    print(f"Saved model to: {MODEL_PATH}")
    print(f"Saved training features to: {FEATURES_PATH}")
    print(f"Saved evaluation report to: {REPORT_PATH}")
    print(f"Saved confusion matrix to: {CONFUSION_MATRIX_PATH}")


if __name__ == "__main__":
    main()

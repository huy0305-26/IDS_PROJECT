from __future__ import annotations

import asyncio
import queue
import re
import shutil
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np
import pandas as pd

try:
    from .utils import get_risk_level
except ImportError:
    from utils import get_risk_level


WINDOW_SECONDS = 5
ALERT_CONFIDENCE_THRESHOLD = 70.0
MODEL_TYPE = "pyshark_activity_random_forest"
ALERT_MERGE_SECONDS = 12

NUMERIC_FEATURES = [
    "window_seconds",
    "flow_count",
    "packet_count",
    "byte_count",
    "duration_sum",
    "packet_rate",
    "byte_rate",
    "avg_packet_size",
    "avg_packets_per_flow",
    "unique_src_ports",
    "unique_dst_ports",
    "min_src_port",
    "max_src_port",
    "src_port_span",
    "common_src_port",
    "min_dst_port",
    "max_dst_port",
    "dst_port_span",
    "common_dst_port",
    "syn_count",
    "ack_count",
    "rst_count",
    "http_request_count",
    "http_response_count",
    "http_error_count",
    "smb_packet_count",
    "dcerpc_packet_count",
    "broadcast_packet_count",
    "ftp_user_count",
    "ftp_pass_count",
    "ftp_failed_count",
    "ftp_success_count",
]
CATEGORICAL_FEATURES = ["protocol", "service"]
FEATURE_COLUMNS = NUMERIC_FEATURES + CATEGORICAL_FEATURES

SERVICE_PORTS = {
    20: "ftp",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "smb",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    8080: "http",
}


@dataclass
class CaptureInterface:
    display_name: str
    interface_id: str


def resolve_tshark_command() -> str:
    tshark_path = shutil.which("tshark") or shutil.which("tshark.exe")
    if tshark_path:
        return tshark_path

    for path in (r"C:\Program Files\Wireshark\tshark.exe", r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if Path(path).exists():
            return path

    return "tshark"


def list_tshark_interfaces() -> List[CaptureInterface]:
    try:
        completed = subprocess.run(
            [resolve_tshark_command(), "-D"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Cannot find tshark. Install Wireshark/TShark and Npcap.") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Failed to list interfaces using tshark -D. {(exc.stderr or '').strip()}") from exc

    interfaces: List[CaptureInterface] = []
    for line in completed.stdout.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)\s*$", line)
        if not match:
            continue
        number, body = match.groups()
        interface_id = body
        friendly_name = body
        friendly_match = re.match(r"^(.*?)\s+\((.*?)\)\s*$", body)
        if friendly_match:
            interface_id = friendly_match.group(1).strip()
            friendly_name = friendly_match.group(2).strip()
        interfaces.append(CaptureInterface(f"{number}. {friendly_name} [{interface_id}]", interface_id))

    if not interfaces:
        raise RuntimeError("No interfaces were returned by tshark -D.")
    return interfaces


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _packet_timestamp(packet) -> float:
    sniff_time = getattr(packet, "sniff_time", None)
    if sniff_time is None:
        return time.time()
    return sniff_time.timestamp()


def _tcp_flag(packet, field_name: str, bitmask: int) -> int:
    if not hasattr(packet, "tcp"):
        return 0
    raw_value = str(getattr(packet.tcp, field_name, "0")).strip().lower()
    if raw_value in {"1", "true", "set", "yes"}:
        return 1
    flags_value = str(getattr(packet.tcp, "flags", "")).strip().lower()
    try:
        return 1 if int(flags_value, 16) & bitmask else 0
    except ValueError:
        return 0


def _service_from_port(src_port: int, dst_port: int) -> str:
    return SERVICE_PORTS.get(dst_port) or SERVICE_PORTS.get(src_port) or "-"


def _is_broadcast_or_multicast(ip_address: str) -> bool:
    if not ip_address:
        return False
    if ip_address == "255.255.255.255" or ip_address.endswith(".255"):
        return True
    try:
        first_octet = int(ip_address.split(".", 1)[0])
    except (ValueError, IndexError):
        return False
    return 224 <= first_octet <= 239


def packet_to_info(packet) -> Optional[Dict[str, object]]:
    if hasattr(packet, "ip"):
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
    elif hasattr(packet, "ipv6"):
        src_ip = packet.ipv6.src
        dst_ip = packet.ipv6.dst
    else:
        return None

    protocol = "other"
    src_port = 0
    dst_port = 0

    if hasattr(packet, "tcp"):
        protocol = "tcp"
        src_port = _safe_int(packet.tcp.srcport)
        dst_port = _safe_int(packet.tcp.dstport)
    elif hasattr(packet, "udp"):
        protocol = "udp"
        src_port = _safe_int(packet.udp.srcport)
        dst_port = _safe_int(packet.udp.dstport)
    elif hasattr(packet, "icmp") or hasattr(packet, "icmpv6"):
        protocol = "icmp"

    ftp_command = ""
    ftp_response_code = ""
    if hasattr(packet, "ftp"):
        ftp_command = str(getattr(packet.ftp, "request_command", "") or "").upper()
        ftp_response_code = str(getattr(packet.ftp, "response_code", "") or "")

    http_request_method = ""
    http_response_code = ""
    if hasattr(packet, "http"):
        http_request_method = str(getattr(packet.http, "request_method", "") or "").upper()
        http_response_code = str(getattr(packet.http, "response_code", "") or "")

    layer_names = {getattr(layer, "layer_name", "").lower() for layer in getattr(packet, "layers", [])}
    smb_present = bool({"smb", "smb2", "nbss"} & layer_names) or hasattr(packet, "smb") or hasattr(packet, "smb2")
    dcerpc_present = "dcerpc" in layer_names or hasattr(packet, "dcerpc")

    length = _safe_int(getattr(packet, "length", 0), default=0)
    return {
        "timestamp": _packet_timestamp(packet),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "length": length,
        "syn": _tcp_flag(packet, "flags_syn", 0x02),
        "ack": _tcp_flag(packet, "flags_ack", 0x10),
        "rst": _tcp_flag(packet, "flags_reset", 0x04),
        "http_request": 1 if http_request_method else 0,
        "http_response": 1 if http_response_code else 0,
        "http_error": 1 if http_response_code.startswith(("3", "4", "5")) else 0,
        "smb_packet": 1 if smb_present else 0,
        "dcerpc_packet": 1 if dcerpc_present else 0,
        "broadcast_packet": 1 if _is_broadcast_or_multicast(dst_ip) else 0,
        "ftp_user": 1 if ftp_command == "USER" else 0,
        "ftp_pass": 1 if ftp_command == "PASS" else 0,
        "ftp_failed": 1 if ftp_response_code == "530" else 0,
        "ftp_success": 1 if ftp_response_code == "230" else 0,
    }


class FlowAggregator:
    def __init__(self) -> None:
        self._flows: Dict[Tuple[str, str, int, int, str], Dict[str, object]] = {}

    def add_packet(self, info: Dict[str, object]) -> None:
        key = (
            str(info["src_ip"]),
            str(info["dst_ip"]),
            int(info["src_port"]),
            int(info["dst_port"]),
            str(info["protocol"]),
        )
        now = float(info["timestamp"])
        length = int(info["length"])

        if key not in self._flows:
            self._flows[key] = {
                "src_ip": key[0],
                "dst_ip": key[1],
                "src_port": key[2],
                "dst_port": key[3],
                "protocol": key[4],
                "first_seen": now,
                "last_seen": now,
                "packets": 0,
                "bytes": 0,
                "lengths": [],
                "syn_count": 0,
                "ack_count": 0,
                "rst_count": 0,
                "http_request_count": 0,
                "http_response_count": 0,
                "http_error_count": 0,
                "smb_packet_count": 0,
                "dcerpc_packet_count": 0,
                "broadcast_packet_count": 0,
                "ftp_user_count": 0,
                "ftp_pass_count": 0,
                "ftp_failed_count": 0,
                "ftp_success_count": 0,
            }

        flow = self._flows[key]
        flow["last_seen"] = now
        flow["packets"] = int(flow["packets"]) + 1
        flow["bytes"] = int(flow["bytes"]) + length
        flow["lengths"].append(length)
        flow["syn_count"] = int(flow["syn_count"]) + int(info.get("syn", 0))
        flow["ack_count"] = int(flow["ack_count"]) + int(info.get("ack", 0))
        flow["rst_count"] = int(flow["rst_count"]) + int(info.get("rst", 0))
        flow["http_request_count"] = int(flow["http_request_count"]) + int(info.get("http_request", 0))
        flow["http_response_count"] = int(flow["http_response_count"]) + int(info.get("http_response", 0))
        flow["http_error_count"] = int(flow["http_error_count"]) + int(info.get("http_error", 0))
        flow["smb_packet_count"] = int(flow["smb_packet_count"]) + int(info.get("smb_packet", 0))
        flow["dcerpc_packet_count"] = int(flow["dcerpc_packet_count"]) + int(info.get("dcerpc_packet", 0))
        flow["broadcast_packet_count"] = int(flow["broadcast_packet_count"]) + int(info.get("broadcast_packet", 0))
        flow["ftp_user_count"] = int(flow["ftp_user_count"]) + int(info.get("ftp_user", 0))
        flow["ftp_pass_count"] = int(flow["ftp_pass_count"]) + int(info.get("ftp_pass", 0))
        flow["ftp_failed_count"] = int(flow["ftp_failed_count"]) + int(info.get("ftp_failed", 0))
        flow["ftp_success_count"] = int(flow["ftp_success_count"]) + int(info.get("ftp_success", 0))

    def flush(self) -> List[Dict[str, object]]:
        flows = list(self._flows.values())
        self._flows.clear()
        snapshots: List[Dict[str, object]] = []

        for flow in flows:
            duration = max(float(flow["last_seen"]) - float(flow["first_seen"]), 0.000001)
            lengths = flow["lengths"] or [0]
            packets = int(flow["packets"])
            total_bytes = int(flow["bytes"])
            snapshots.append(
                {
                    "captured_at": datetime.fromtimestamp(float(flow["last_seen"])).isoformat(timespec="seconds"),
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": flow["src_port"],
                    "dst_port": flow["dst_port"],
                    "protocol": flow["protocol"],
                    "service": _service_from_port(int(flow["src_port"]), int(flow["dst_port"])),
                    "duration": duration,
                    "packets": packets,
                    "bytes": total_bytes,
                    "mean_packet_size": float(np.mean(lengths)),
                    "packet_rate": packets / duration,
                    "byte_rate": total_bytes / duration,
                    "syn_count": int(flow["syn_count"]),
                    "ack_count": int(flow["ack_count"]),
                    "rst_count": int(flow["rst_count"]),
                    "http_request_count": int(flow["http_request_count"]),
                    "http_response_count": int(flow["http_response_count"]),
                    "http_error_count": int(flow["http_error_count"]),
                    "smb_packet_count": int(flow["smb_packet_count"]),
                    "dcerpc_packet_count": int(flow["dcerpc_packet_count"]),
                    "broadcast_packet_count": int(flow["broadcast_packet_count"]),
                    "ftp_user_count": int(flow["ftp_user_count"]),
                    "ftp_pass_count": int(flow["ftp_pass_count"]),
                    "ftp_failed_count": int(flow["ftp_failed_count"]),
                    "ftp_success_count": int(flow["ftp_success_count"]),
                }
            )
        return snapshots


def _activity_key(flow: Dict[str, object]) -> Tuple[object, ...]:
    protocol = str(flow.get("protocol", "")).lower()
    src_ip = str(flow.get("src_ip", ""))
    dst_ip = str(flow.get("dst_ip", ""))
    src_port = int(flow.get("src_port", 0) or 0)
    dst_port = int(flow.get("dst_port", 0) or 0)
    service = str(flow.get("service", "-")).lower()

    if protocol == "icmp":
        endpoint_a, endpoint_b = sorted([src_ip, dst_ip])
        return ("icmp", endpoint_a, endpoint_b)
    if protocol == "udp":
        if dst_port in SERVICE_PORTS:
            return ("udp-service", src_ip, dst_ip, dst_port)
        if src_port in SERVICE_PORTS:
            return ("udp-service", dst_ip, src_ip, src_port)
        return ("udp", src_ip, dst_ip, dst_port)
    if protocol == "tcp" and 21 in {src_port, dst_port}:
        attacker_ip, target_ip = (src_ip, dst_ip) if dst_port == 21 else (dst_ip, src_ip)
        return ("ftp", attacker_ip, target_ip)
    if protocol == "tcp" and 445 in {src_port, dst_port}:
        attacker_ip, target_ip = (src_ip, dst_ip) if dst_port == 445 else (dst_ip, src_ip)
        return ("smb", attacker_ip, target_ip, 445)
    if protocol == "tcp" and 139 in {src_port, dst_port}:
        attacker_ip, target_ip = (src_ip, dst_ip) if dst_port == 139 else (dst_ip, src_ip)
        return ("smb", attacker_ip, target_ip, 139)
    if protocol == "tcp" and dst_port in {80, 443, 8080}:
        return ("http", src_ip, dst_ip, dst_port)
    if protocol == "tcp" and src_port in {80, 443, 8080}:
        return ("http", dst_ip, src_ip, src_port)
    if protocol == "tcp" and service in {"http", "https"}:
        service_port = dst_port if dst_port > 0 else src_port
        return ("http", src_ip, dst_ip, service_port)
    if protocol == "tcp":
        return ("tcp", src_ip, dst_ip)
    return (protocol or "other", src_ip, dst_ip, dst_port)


def _display_port(values: Iterable[int]) -> object:
    clean_values = sorted({int(value) for value in values if int(value) > 0})
    if not clean_values:
        return 0
    if len(clean_values) == 1:
        return clean_values[0]
    return f"{clean_values[0]}-{clean_values[-1]}"


def _activity_service(protocol: str, dst_ports: List[int], base_service: str, flow_count: int) -> str:
    unique_ports = sorted({port for port in dst_ports if port > 0})
    if protocol == "icmp":
        return "icmp"
    if protocol == "udp" and 53 in unique_ports:
        return "dns"
    if protocol == "tcp" and 21 in unique_ports:
        return "ftp"
    if protocol == "tcp" and any(port in {139, 445} for port in unique_ports):
        return "smb"
    if protocol == "tcp" and any(port in {80, 443, 8080} for port in unique_ports):
        return "http"
    if protocol == "tcp" and len(unique_ports) >= 2 and flow_count >= 2:
        return "tcp-multi-port"
    return base_service or "-"


def build_activities(flows: List[Dict[str, object]]) -> List[Dict[str, object]]:
    grouped: Dict[Tuple[object, ...], Dict[str, object]] = {}

    for flow in flows:
        key = _activity_key(flow)
        group = grouped.setdefault(
            key,
            {
                "captured_at": flow.get("captured_at", ""),
                "src_ip": flow.get("src_ip", ""),
                "dst_ip": flow.get("dst_ip", ""),
                "protocol": str(flow.get("protocol", "other")).lower(),
                "service": str(flow.get("service", "-")).lower(),
                "src_ports": [],
                "dst_ports": [],
                "flow_count": 0,
                "packet_count": 0,
                "byte_count": 0,
                "duration_sum": 0.0,
                "syn_count": 0,
                "ack_count": 0,
                "rst_count": 0,
                "http_request_count": 0,
                "http_response_count": 0,
                "http_error_count": 0,
                "smb_packet_count": 0,
                "dcerpc_packet_count": 0,
                "broadcast_packet_count": 0,
                "ftp_user_count": 0,
                "ftp_pass_count": 0,
                "ftp_failed_count": 0,
                "ftp_success_count": 0,
            },
        )

        src_port = int(flow.get("src_port", 0) or 0)
        dst_port = int(flow.get("dst_port", 0) or 0)
        packets = int(flow.get("packets", 0) or 0)
        byte_count = int(flow.get("bytes", 0) or 0)

        group["captured_at"] = flow.get("captured_at", group["captured_at"])
        group["src_ports"].append(src_port)
        group["dst_ports"].append(dst_port)
        group["flow_count"] = int(group["flow_count"]) + 1
        group["packet_count"] = int(group["packet_count"]) + packets
        group["byte_count"] = int(group["byte_count"]) + byte_count
        group["duration_sum"] = float(group["duration_sum"]) + float(flow.get("duration", 0.0) or 0.0)
        for name in (
            "syn_count",
            "ack_count",
            "rst_count",
            "http_request_count",
            "http_response_count",
            "http_error_count",
            "smb_packet_count",
            "dcerpc_packet_count",
            "broadcast_packet_count",
            "ftp_user_count",
            "ftp_pass_count",
            "ftp_failed_count",
            "ftp_success_count",
        ):
            group[name] = int(group[name]) + int(flow.get(name, 0) or 0)

    activities: List[Dict[str, object]] = []
    for group in grouped.values():
        src_ports = sorted(group["src_ports"])
        dst_ports = sorted(group["dst_ports"])
        src_port_counts = Counter(src_ports)
        dst_port_counts = Counter(dst_ports)
        flow_count = int(group["flow_count"])
        packet_count = int(group["packet_count"])
        byte_count = int(group["byte_count"])
        duration_sum = max(float(group["duration_sum"]), 0.000001)
        protocol = str(group["protocol"]).lower()
        service = _activity_service(protocol, dst_ports, str(group["service"]), flow_count)
        positive_dst_ports = [port for port in dst_ports if port > 0]
        min_dst_port = min(positive_dst_ports, default=0)
        max_dst_port = max(positive_dst_ports, default=0)
        positive_src_ports = [port for port in src_ports if port > 0]
        min_src_port = min(positive_src_ports, default=0)
        max_src_port = max(positive_src_ports, default=0)

        activities.append(
            {
                "captured_at": group["captured_at"],
                "src_ip": group["src_ip"],
                "dst_ip": group["dst_ip"],
                "src_port": "multi" if len({port for port in src_ports if port > 0}) > 1 else _display_port(src_ports),
                "dst_port": _display_port(dst_ports),
                "protocol": protocol,
                "service": service,
                "window_seconds": WINDOW_SECONDS,
                "flow_count": flow_count,
                "packet_count": packet_count,
                "byte_count": byte_count,
                "duration_sum": duration_sum,
                "packet_rate": packet_count / duration_sum,
                "byte_rate": byte_count / duration_sum,
                "avg_packet_size": byte_count / packet_count if packet_count else 0.0,
                "avg_packets_per_flow": packet_count / flow_count if flow_count else 0.0,
                "unique_src_ports": len({port for port in src_ports if port > 0}),
                "unique_dst_ports": len({port for port in dst_ports if port > 0}),
                "min_src_port": min_src_port,
                "max_src_port": max_src_port,
                "src_port_span": max_src_port - min_src_port if max_src_port and min_src_port else 0,
                "common_src_port": src_port_counts.most_common(1)[0][0] if src_port_counts else 0,
                "min_dst_port": min_dst_port,
                "max_dst_port": max_dst_port,
                "dst_port_span": max_dst_port - min_dst_port if max_dst_port and min_dst_port else 0,
                "common_dst_port": dst_port_counts.most_common(1)[0][0] if dst_port_counts else 0,
                "syn_count": int(group["syn_count"]),
                "ack_count": int(group["ack_count"]),
                "rst_count": int(group["rst_count"]),
                "http_request_count": int(group["http_request_count"]),
                "http_response_count": int(group["http_response_count"]),
                "http_error_count": int(group["http_error_count"]),
                "smb_packet_count": int(group["smb_packet_count"]),
                "dcerpc_packet_count": int(group["dcerpc_packet_count"]),
                "broadcast_packet_count": int(group["broadcast_packet_count"]),
                "ftp_user_count": int(group["ftp_user_count"]),
                "ftp_pass_count": int(group["ftp_pass_count"]),
                "ftp_failed_count": int(group["ftp_failed_count"]),
                "ftp_success_count": int(group["ftp_success_count"]),
            }
        )
    return activities


def activities_to_frame(activities: List[Dict[str, object]]) -> pd.DataFrame:
    return pd.DataFrame([{column: activity.get(column, 0) for column in FEATURE_COLUMNS} for activity in activities])


def predict_activities(model, activities: List[Dict[str, object]]) -> List[Dict[str, object]]:
    if not activities:
        return []
    if getattr(model, "model_type_", "") != MODEL_TYPE:
        raise ValueError("Loaded model is not a unified PyShark IDS model.")

    X = activities_to_frame(activities)
    predictions = model.predict(X)
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(X)
        confidences = np.max(probabilities, axis=1) * 100
    else:
        confidences = np.full(shape=len(predictions), fill_value=100.0)

    results = []
    for activity, predicted_class, confidence in zip(activities, predictions, confidences):
        predicted_label = str(predicted_class)
        results.append(
            {
                "captured_at": activity.get("captured_at", ""),
                "src_ip": activity.get("src_ip", ""),
                "dst_ip": activity.get("dst_ip", ""),
                "src_port": activity.get("src_port", 0),
                "dst_port": activity.get("dst_port", 0),
                "protocol": activity.get("protocol", ""),
                "service": activity.get("service", ""),
                "packets": activity.get("packet_count", 0),
                "bytes": activity.get("byte_count", 0),
                "duration": round(float(activity.get("duration_sum", 0.0)), 4),
                "predicted_class": predicted_label,
                "confidence": round(float(confidence), 2),
                "risk_level": get_risk_level(predicted_label),
                "detection_source": "RandomForest PyShark model",
            }
        )
    return results


def activities_to_alerts(model, activities: List[Dict[str, object]], confidence_threshold: float = ALERT_CONFIDENCE_THRESHOLD) -> List[Dict[str, object]]:
    alerts = []
    for result in predict_activities(model, activities):
        if result["predicted_class"] == "Normal" or result["confidence"] < confidence_threshold:
            continue
        alerts.append(result)
    return alerts


def alert_merge_key(row: Dict[str, object]) -> Tuple[str, str, str, str, str]:
    src_ip = str(row.get("src_ip", ""))
    dst_ip = str(row.get("dst_ip", ""))
    protocol = str(row.get("protocol", "")).lower()
    service = str(row.get("service", "")).lower()
    predicted_class = str(row.get("predicted_class", ""))

    if protocol in {"icmp", "tcp", "udp"}:
        endpoint_a, endpoint_b = sorted([src_ip, dst_ip])
        return predicted_class, protocol, service, endpoint_a, endpoint_b
    return predicted_class, protocol, service, src_ip, dst_ip


def _alert_timestamp(row: Dict[str, object]) -> float:
    captured_at = str(row.get("captured_at", ""))
    try:
        return datetime.fromisoformat(captured_at).timestamp()
    except ValueError:
        return 0.0


def merge_alerts(alerts: List[Dict[str, object]], merge_seconds: int = ALERT_MERGE_SECONDS) -> List[Dict[str, object]]:
    merged_alerts: List[Dict[str, object]] = []
    active: Dict[Tuple[str, str, str, str, str], Dict[str, object]] = {}

    for alert in sorted(alerts, key=_alert_timestamp):
        key = alert_merge_key(alert)
        timestamp = _alert_timestamp(alert)
        existing = active.get(key)
        if existing and timestamp - float(existing["last_timestamp"]) <= merge_seconds:
            row = existing["row"]
            row["captured_at"] = alert.get("captured_at", row.get("captured_at", ""))
            row["packets"] = int(row.get("packets", 0) or 0) + int(alert.get("packets", 0) or 0)
            row["bytes"] = int(row.get("bytes", 0) or 0) + int(alert.get("bytes", 0) or 0)
            row["confidence"] = max(float(row.get("confidence", 0) or 0), float(alert.get("confidence", 0) or 0))
            existing["last_timestamp"] = timestamp
            continue

        copied = dict(alert)
        merged_alerts.append(copied)
        active[key] = {"row": copied, "last_timestamp": timestamp}

    return merged_alerts


def extract_activities_from_pcap(
    pcap_path: Path | str,
    max_packets: Optional[int] = None,
    max_activities: Optional[int] = None,
    window_seconds: int = WINDOW_SECONDS,
) -> List[Dict[str, object]]:
    import pyshark

    pcap = Path(pcap_path)
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap}")

    activities: List[Dict[str, object]] = []
    aggregator = FlowAggregator()
    last_flush_ts: Optional[float] = None
    packet_count = 0

    capture = pyshark.FileCapture(
        str(pcap),
        keep_packets=False,
        tshark_path=resolve_tshark_command(),
    )
    try:
        for packet in capture:
            packet_info = packet_to_info(packet)
            if packet_info is None:
                continue

            packet_count += 1
            packet_ts = float(packet_info["timestamp"])
            if last_flush_ts is None:
                last_flush_ts = packet_ts

            aggregator.add_packet(packet_info)

            if packet_ts - last_flush_ts >= window_seconds:
                activities.extend(build_activities(aggregator.flush()))
                last_flush_ts = packet_ts
                if max_activities is not None and len(activities) >= max_activities:
                    return activities[:max_activities]

            if max_packets is not None and packet_count >= max_packets:
                break

        activities.extend(build_activities(aggregator.flush()))
        if max_activities is not None:
            return activities[:max_activities]
        return activities
    finally:
        capture.close()


def _tcp_flags_to_counts(flags_value: str) -> Tuple[int, int, int]:
    try:
        value = int(str(flags_value).strip().lower(), 16)
    except ValueError:
        return 0, 0, 0
    syn = 1 if value & 0x02 else 0
    ack = 1 if value & 0x10 else 0
    rst = 1 if value & 0x04 else 0
    return syn, ack, rst


def _fields_to_packet_info(fields: List[str]) -> Optional[Dict[str, object]]:
    if len(fields) < 14 or not fields[0]:
        return None

    src_ip = fields[1] or fields[3]
    dst_ip = fields[2] or fields[4]
    if not src_ip or not dst_ip:
        return None

    tcp_src, tcp_dst = fields[5], fields[6]
    udp_src, udp_dst = fields[7], fields[8]
    proto_number = fields[9]
    frame_len = fields[10]
    tcp_flags = fields[11]
    ftp_command = fields[12].upper() if len(fields) > 12 else ""
    ftp_response_code = fields[13] if len(fields) > 13 else ""
    http_request_method = fields[14].upper() if len(fields) > 14 else ""
    http_response_code = fields[15] if len(fields) > 15 else ""
    protocol_stack = fields[16].lower() if len(fields) > 16 else ""

    protocol = "other"
    src_port = 0
    dst_port = 0
    if tcp_src or tcp_dst:
        protocol = "tcp"
        src_port = _safe_int(tcp_src)
        dst_port = _safe_int(tcp_dst)
    elif udp_src or udp_dst:
        protocol = "udp"
        src_port = _safe_int(udp_src)
        dst_port = _safe_int(udp_dst)
    elif proto_number == "1" or proto_number == "58":
        protocol = "icmp"

    syn, ack, rst = _tcp_flags_to_counts(tcp_flags)
    return {
        "timestamp": float(fields[0]),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "length": _safe_int(frame_len),
        "syn": syn,
        "ack": ack,
        "rst": rst,
        "http_request": 1 if http_request_method else 0,
        "http_response": 1 if http_response_code else 0,
        "http_error": 1 if http_response_code.startswith(("3", "4", "5")) else 0,
        "smb_packet": 1 if any(name in protocol_stack for name in ("smb", "smb2", "nbss")) else 0,
        "dcerpc_packet": 1 if "dcerpc" in protocol_stack else 0,
        "broadcast_packet": 1 if _is_broadcast_or_multicast(dst_ip) else 0,
        "ftp_user": 1 if ftp_command == "USER" else 0,
        "ftp_pass": 1 if ftp_command == "PASS" else 0,
        "ftp_failed": 1 if ftp_response_code == "530" else 0,
        "ftp_success": 1 if ftp_response_code == "230" else 0,
    }


def extract_activities_from_pcap_fast(
    pcap_path: Path | str,
    max_packets: Optional[int] = None,
    max_activities: Optional[int] = None,
    window_seconds: int = WINDOW_SECONDS,
) -> List[Dict[str, object]]:
    """Extract the same activity features using TShark fields streaming for large offline PCAPs."""
    pcap = Path(pcap_path)
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap}")

    cmd = [
        resolve_tshark_command(),
        "-r",
        str(pcap),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.srcport",
        "-e",
        "udp.dstport",
        "-e",
        "ip.proto",
        "-e",
        "frame.len",
        "-e",
        "tcp.flags",
        "-e",
        "ftp.request.command",
        "-e",
        "ftp.response.code",
        "-e",
        "http.request.method",
        "-e",
        "http.response.code",
        "-e",
        "frame.protocols",
    ]

    activities: List[Dict[str, object]] = []
    aggregator = FlowAggregator()
    last_flush_ts: Optional[float] = None
    packet_count = 0

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    try:
        assert process.stdout is not None
        for line in process.stdout:
            fields = line.rstrip("\n").split("\t")
            packet_info = _fields_to_packet_info(fields)
            if packet_info is None:
                continue

            packet_count += 1
            packet_ts = float(packet_info["timestamp"])
            if last_flush_ts is None:
                last_flush_ts = packet_ts

            aggregator.add_packet(packet_info)
            if packet_ts - last_flush_ts >= window_seconds:
                activities.extend(build_activities(aggregator.flush()))
                last_flush_ts = packet_ts
                if max_activities is not None and len(activities) >= max_activities:
                    process.terminate()
                    return activities[:max_activities]

            if max_packets is not None and packet_count >= max_packets:
                process.terminate()
                break

        activities.extend(build_activities(aggregator.flush()))
        if max_activities is not None:
            return activities[:max_activities]
        return activities
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


class LiveCaptureWorker:
    def __init__(self, interface_id: str, output_queue: queue.Queue, interval_seconds: int = WINDOW_SECONDS) -> None:
        self.interface_id = interface_id
        self.output_queue = output_queue
        self.interval_seconds = interval_seconds
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.capture = None

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._run, name="LiveCaptureWorker", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.capture is not None:
            try:
                self.capture.close()
            except Exception:
                pass

    def _run(self) -> None:
        event_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(event_loop)

        try:
            import pyshark
        except ImportError:
            self.output_queue.put({"type": "error", "message": "PyShark is not installed. Run: pip install pyshark"})
            return

        aggregator = FlowAggregator()
        last_flush = time.time()

        try:
            self.capture = pyshark.LiveCapture(
                interface=self.interface_id,
                tshark_path=resolve_tshark_command(),
                eventloop=event_loop,
            )
            self.output_queue.put({"type": "status", "message": f"Monitoring started on {self.interface_id}"})

            for packet in self.capture.sniff_continuously():
                if self.stop_event.is_set():
                    break
                packet_info = packet_to_info(packet)
                if packet_info is not None:
                    aggregator.add_packet(packet_info)

                now = time.time()
                if now - last_flush >= self.interval_seconds:
                    activities = build_activities(aggregator.flush())
                    if activities:
                        self.output_queue.put({"type": "activities", "activities": activities})
                    last_flush = now

            remaining = build_activities(aggregator.flush())
            if remaining:
                self.output_queue.put({"type": "activities", "activities": remaining})
            self.output_queue.put({"type": "status", "message": "Monitoring stopped."})
        except Exception as exc:
            self.output_queue.put({"type": "error", "message": str(exc)})
        finally:
            if self.capture is not None:
                try:
                    self.capture.close()
                except Exception:
                    pass
            try:
                event_loop.close()
            except Exception:
                pass

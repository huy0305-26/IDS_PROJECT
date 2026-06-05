from pathlib import Path
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import pandas as pd

from src.ids_features import LiveCaptureWorker, activities_to_alerts, list_tshark_interfaces, predict_activities
from src.predict_pcap import load_model, predict_pcap


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "ids_pyshark_random_forest.joblib"
DEFAULT_PCAP_EXPORT_PATH = PROJECT_ROOT / "results" / "pcap_prediction_result.csv"
DEFAULT_LIVE_EXPORT_PATH = PROJECT_ROOT / "results" / "live_alerts.csv"
LIVE_ALERT_MERGE_SECONDS = 12


class IDSApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AI Network Intrusion Detection System")
        self.geometry("1220x760")
        self.minsize(1060, 660)

        self.model = None
        self.model_path = None
        self.pcap_path = None
        self.pcap_result_df = None
        self.pcap_worker_thread = None

        self.interfaces = {}
        self.live_queue = queue.Queue()
        self.live_worker = None
        self.live_alerts = []
        self.live_alert_items = {}
        self.monitoring = False

        self._configure_style()
        self._build_ui()
        self._try_load_default_model()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_style(self):
        self.configure(bg="#f4f6f8")
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 6))
        style.configure("TLabel", background="#f4f6f8", font=("Segoe UI", 10))
        style.configure("TNotebook", background="#f4f6f8", borderwidth=0)
        style.configure("TNotebook.Tab", font=("Segoe UI", 10), padding=(12, 6))

    def _build_ui(self):
        header = ttk.Frame(self, padding=(18, 16, 18, 8))
        header.pack(fill=tk.X)

        ttk.Label(
            header,
            text="AI Network Intrusion Detection System",
            font=("Segoe UI", 20, "bold"),
        ).pack(anchor=tk.W)

        ttk.Label(
            header,
            text="Unified PyShark + Random Forest PCAP and Live Traffic Classification",
            font=("Segoe UI", 11),
            foreground="#4a5568",
        ).pack(anchor=tk.W, pady=(4, 0))

        model_bar = ttk.Frame(self, padding=(18, 6, 18, 0))
        model_bar.pack(fill=tk.X)
        ttk.Button(model_bar, text="Load Model", command=self.load_model_file).pack(side=tk.LEFT, padx=(0, 8))
        self.model_status = ttk.Label(model_bar, text="Model: not loaded", foreground="#4a5568")
        self.model_status.pack(side=tk.LEFT, padx=(4, 0))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=18, pady=(8, 18))

        pcap_tab = ttk.Frame(self.notebook)
        live_tab = ttk.Frame(self.notebook)
        self.notebook.add(pcap_tab, text="PCAP Detection")
        self.notebook.add(live_tab, text="Live Monitor")

        self._build_pcap_tab(pcap_tab)
        self._build_live_tab(live_tab)

    def _build_pcap_tab(self, parent):
        controls = ttk.Frame(parent, padding=(0, 8))
        controls.pack(fill=tk.X)

        ttk.Button(controls, text="Upload PCAP", command=self.upload_pcap).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Detect Intrusion", command=self.detect_pcap).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Export Result", command=self.export_pcap_result).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Clear", command=self.clear_pcap_results).pack(side=tk.LEFT, padx=(0, 8))

        self.pcap_status = ttk.Label(controls, text="PCAP: not selected", foreground="#4a5568")
        self.pcap_status.pack(side=tk.LEFT, padx=(12, 0))

        table_frame = ttk.Frame(parent)
        table_frame.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        self.pcap_tree = self._create_result_tree(table_frame)

        self.pcap_summary = ttk.Label(parent, text="Status: waiting for PCAP analysis.", foreground="#4a5568")
        self.pcap_summary.pack(fill=tk.X, pady=(8, 0))

    def _build_live_tab(self, parent):
        controls = ttk.Frame(parent, padding=(0, 8))
        controls.pack(fill=tk.X)

        ttk.Label(controls, text="Interface:").pack(side=tk.LEFT, padx=(0, 6))
        self.interface_combo = ttk.Combobox(controls, state="readonly", width=64)
        self.interface_combo.pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(controls, text="Refresh Interfaces", command=lambda: self.refresh_interfaces(show_errors=True)).pack(
            side=tk.LEFT,
            padx=(0, 8),
        )
        ttk.Button(controls, text="Start Monitoring", command=self.start_live_monitoring).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Stop Monitoring", command=self.stop_live_monitoring).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Export Live Alerts", command=self.export_live_alerts).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(controls, text="Clear Alerts", command=self.clear_live_alerts).pack(side=tk.LEFT, padx=(0, 8))

        self.live_status = ttk.Label(parent, text="Live Status: choose an interface and start monitoring.", foreground="#4a5568")
        self.live_status.pack(fill=tk.X, pady=(0, 8))

        table_frame = ttk.Frame(parent)
        table_frame.pack(fill=tk.BOTH, expand=True)
        self.live_tree = self._create_result_tree(table_frame)

        self.after(200, lambda: self.refresh_interfaces(show_errors=False))

    def _create_result_tree(self, parent):
        columns = ("time", "src", "dst", "proto", "service", "predicted_class", "confidence", "risk_level", "source", "packets", "bytes")
        tree = ttk.Treeview(parent, columns=columns, show="headings")
        headings = {
            "time": "Time",
            "src": "Source",
            "dst": "Destination",
            "proto": "Protocol",
            "service": "Service",
            "predicted_class": "Predicted Class",
            "confidence": "Confidence",
            "risk_level": "Risk Level",
            "source": "Detector",
            "packets": "Packets",
            "bytes": "Bytes",
        }
        for column, title in headings.items():
            tree.heading(column, text=title)

        widths = {
            "time": 150,
            "src": 170,
            "dst": 170,
            "proto": 90,
            "service": 110,
            "predicted_class": 150,
            "confidence": 110,
            "risk_level": 100,
            "source": 190,
            "packets": 90,
            "bytes": 100,
        }
        for column, width in widths.items():
            tree.column(column, width=width, anchor=tk.CENTER if column in {"proto", "confidence", "risk_level", "packets", "bytes"} else tk.W)

        y_scroll = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=tree.yview)
        x_scroll = ttk.Scrollbar(parent, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        return tree

    def _try_load_default_model(self):
        if not DEFAULT_MODEL_PATH.exists():
            self.model_status.config(text="Model: not found. Run python src/train_pyshark_model.py")
            return
        try:
            self.model = load_model(DEFAULT_MODEL_PATH)
            self.model_path = DEFAULT_MODEL_PATH
            self._update_model_status()
        except Exception as exc:
            self.model_status.config(text=f"Model: failed to load default model ({exc})")

    def _update_model_status(self):
        text = self.model_path.name if self.model_path else "not loaded"
        self.model_status.config(text=f"Model: {text}")

    def load_model_file(self):
        path = filedialog.askopenfilename(
            title="Select unified PyShark IDS model",
            initialdir=DEFAULT_MODEL_PATH.parent,
            filetypes=[("Joblib model", "*.joblib"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            self.model = load_model(path)
            self.model_path = Path(path)
            self._update_model_status()
            messagebox.showinfo("Load Model", "Model loaded successfully.")
        except Exception as exc:
            messagebox.showerror("Load Model Error", str(exc))

    def upload_pcap(self):
        path = filedialog.askopenfilename(
            title="Select PCAP/PCAPNG file",
            initialdir=PROJECT_ROOT / "data",
            filetypes=[("Capture files", "*.pcap *.pcapng"), ("All files", "*.*")],
        )
        if not path:
            return
        suffix = Path(path).suffix.lower()
        if suffix not in {".pcap", ".pcapng"}:
            messagebox.showerror("PCAP Error", "Please select a .pcap or .pcapng file.")
            return
        self.pcap_path = Path(path)
        self.pcap_result_df = None
        self.pcap_status.config(text=f"PCAP: {self.pcap_path.name}")
        self.pcap_summary.config(text="Status: PCAP selected.")

    def detect_pcap(self):
        if self.model is None:
            messagebox.showerror("Missing Model", "Please load or train the unified PyShark model first.")
            return
        if self.pcap_path is None:
            messagebox.showerror("Missing PCAP", "Please upload a PCAP file before detection.")
            return
        if self.pcap_worker_thread and self.pcap_worker_thread.is_alive():
            messagebox.showinfo("PCAP Detection", "PCAP detection is already running.")
            return

        self.pcap_tree.delete(*self.pcap_tree.get_children())
        self.pcap_summary.config(text="Status: analyzing PCAP with PyShark...")
        self.pcap_worker_thread = threading.Thread(target=self._run_pcap_detection, daemon=True)
        self.pcap_worker_thread.start()

    def _run_pcap_detection(self):
        try:
            result_df = predict_pcap(self.model, self.pcap_path)
            self.after(0, lambda: self._finish_pcap_detection(result_df, None))
        except Exception as exc:
            self.after(0, lambda: self._finish_pcap_detection(pd.DataFrame(), exc))

    def _finish_pcap_detection(self, result_df: pd.DataFrame, error):
        if error is not None:
            self.pcap_summary.config(text=f"Status: error - {error}")
            messagebox.showerror("PCAP Detection Error", str(error))
            return

        self.pcap_result_df = result_df
        self._populate_tree(self.pcap_tree, result_df)
        self.pcap_summary.config(text=f"Status: {len(result_df)} suspicious activities detected.")
        messagebox.showinfo("PCAP Detection", "PCAP detection completed.")

    def _populate_tree(self, tree, df: pd.DataFrame):
        tree.delete(*tree.get_children())
        for _, row in df.iterrows():
            tree.insert(
                "",
                tk.END,
                values=(
                    row.get("captured_at", ""),
                    f"{row.get('src_ip', '')}:{row.get('src_port', '')}",
                    f"{row.get('dst_ip', '')}:{row.get('dst_port', '')}",
                    row.get("protocol", ""),
                    row.get("service", ""),
                    row.get("predicted_class", ""),
                    f"{float(row.get('confidence', 0)):.2f}%",
                    row.get("risk_level", ""),
                    row.get("detection_source", "RandomForest PyShark model"),
                    row.get("packets", 0),
                    row.get("bytes", 0),
                ),
            )
        if len(df) > 0:
            tree.yview_moveto(1)

    def export_pcap_result(self):
        if self.pcap_result_df is None or self.pcap_result_df.empty:
            messagebox.showerror("No Result", "Please run PCAP detection before exporting.")
            return
        DEFAULT_PCAP_EXPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        path = filedialog.asksaveasfilename(
            title="Export PCAP prediction result",
            initialdir=DEFAULT_PCAP_EXPORT_PATH.parent,
            initialfile=DEFAULT_PCAP_EXPORT_PATH.name,
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        self.pcap_result_df.to_csv(path, index=False)
        messagebox.showinfo("Export Result", f"Result exported successfully:\n{path}")

    def clear_pcap_results(self):
        self.pcap_tree.delete(*self.pcap_tree.get_children())
        self.pcap_result_df = None
        self.pcap_path = None
        self.pcap_status.config(text="PCAP: not selected")
        self.pcap_summary.config(text="Status: waiting for PCAP analysis.")

    def refresh_interfaces(self, show_errors=True):
        try:
            interfaces = list_tshark_interfaces()
            self.interfaces = {item.display_name: item.interface_id for item in interfaces}
            values = list(self.interfaces.keys())
            self.interface_combo["values"] = values
            if values and not self.interface_combo.get():
                vmnet1 = next((value for value in values if "VMware Network Adapter VMnet1" in value), values[0])
                self.interface_combo.set(vmnet1)
            self.live_status.config(text=f"Live Status: found {len(values)} capture interface(s).")
        except Exception as exc:
            self.live_status.config(text="Live Status: cannot load interfaces. Check Wireshark/TShark/Npcap.")
            if show_errors:
                messagebox.showerror("Interface Error", str(exc))

    def start_live_monitoring(self):
        if self.model is None:
            messagebox.showerror("Missing Model", "Please load or train the unified PyShark model first.")
            return

        selected_display = self.interface_combo.get()
        selected_interface = self.interfaces.get(selected_display)
        if not selected_interface:
            messagebox.showerror("Missing Interface", "Please select a network interface first.")
            return
        if self.monitoring:
            messagebox.showinfo("Live Monitor", "Live monitoring is already running.")
            return

        self.live_queue = queue.Queue()
        self.live_worker = LiveCaptureWorker(selected_interface, self.live_queue)
        self.monitoring = True
        self.live_worker.start()
        self.live_status.config(text=f"Live Status: starting capture on {selected_display}.")
        self._poll_live_queue()

    def stop_live_monitoring(self):
        if self.live_worker is not None:
            self.live_worker.stop()
        self.monitoring = False
        self.live_status.config(text="Live Status: stopping capture...")

    def _poll_live_queue(self):
        try:
            while True:
                event = self.live_queue.get_nowait()
                event_type = event.get("type")
                if event_type == "status":
                    self.live_status.config(text=f"Live Status: {event.get('message', '')}")
                elif event_type == "error":
                    self.monitoring = False
                    self.live_status.config(text=f"Live Status: error - {event.get('message', '')}")
                    messagebox.showerror("Live Monitor Error", event.get("message", "Unknown live monitor error."))
                elif event_type == "activities":
                    self._handle_live_activities(event.get("activities", []))
        except queue.Empty:
            pass

        worker_alive = self.live_worker is not None and self.live_worker.thread is not None and self.live_worker.thread.is_alive()
        if self.monitoring or worker_alive or not self.live_queue.empty():
            self.after(500, self._poll_live_queue)

    def _handle_live_activities(self, activities):
        try:
            alerts = activities_to_alerts(self.model, activities)
        except Exception as exc:
            self.monitoring = False
            if self.live_worker is not None:
                self.live_worker.stop()
            messagebox.showerror("Live Prediction Error", str(exc))
            return

        if alerts:
            new_count = self._merge_live_alerts(alerts)
            if new_count:
                self.live_status.config(text=f"Live Status: {new_count} new suspicious activity detected.")
            else:
                self.live_status.config(text=f"Live Status: suspicious activity updated.")
        else:
            predictions = predict_activities(self.model, activities)
            if predictions:
                top = max(predictions, key=lambda item: float(item.get("confidence", 0)))
                self.live_status.config(
                    text=(
                        "Live Status: analyzed "
                        f"{len(activities)} activities, no alert. "
                        f"Top model output: {top.get('predicted_class')} "
                        f"{float(top.get('confidence', 0)):.2f}%."
                    )
                )
            else:
                self.live_status.config(text=f"Live Status: analyzed {len(activities)} activities, no alert in this window.")

    def _live_alert_key(self, row):
        src_ip = str(row.get("src_ip", ""))
        dst_ip = str(row.get("dst_ip", ""))
        protocol = str(row.get("protocol", "")).lower()
        service = str(row.get("service", "")).lower()
        predicted_class = str(row.get("predicted_class", ""))

        if protocol in {"icmp", "tcp", "udp"}:
            endpoint_a, endpoint_b = sorted([src_ip, dst_ip])
            return predicted_class, protocol, service, endpoint_a, endpoint_b
        return predicted_class, protocol, service, src_ip, dst_ip

    def _tree_values(self, row):
        return (
            row.get("captured_at", ""),
            f"{row.get('src_ip', '')}:{row.get('src_port', '')}",
            f"{row.get('dst_ip', '')}:{row.get('dst_port', '')}",
            row.get("protocol", ""),
            row.get("service", ""),
            row.get("predicted_class", ""),
            f"{float(row.get('confidence', 0)):.2f}%",
            row.get("risk_level", ""),
            row.get("detection_source", "RandomForest PyShark model"),
            row.get("packets", 0),
            row.get("bytes", 0),
        )

    def _merge_live_alerts(self, rows):
        new_count = 0
        now = time.time()
        for row in rows:
            key = self._live_alert_key(row)
            existing = self.live_alert_items.get(key)
            if existing and now - existing["last_seen"] <= LIVE_ALERT_MERGE_SECONDS:
                merged = existing["row"]
                merged["captured_at"] = row.get("captured_at", merged.get("captured_at", ""))
                merged["packets"] = int(merged.get("packets", 0) or 0) + int(row.get("packets", 0) or 0)
                merged["bytes"] = int(merged.get("bytes", 0) or 0) + int(row.get("bytes", 0) or 0)
                merged["confidence"] = max(float(merged.get("confidence", 0) or 0), float(row.get("confidence", 0) or 0))
                self.live_tree.item(existing["item_id"], values=self._tree_values(merged))
                existing["last_seen"] = now
                continue

            item_id = self.live_tree.insert(
                "",
                tk.END,
                values=self._tree_values(row),
            )
            self.live_alerts.append(row)
            self.live_alert_items[key] = {"row": row, "item_id": item_id, "last_seen": now}
            new_count += 1
        self.live_tree.yview_moveto(1)
        return new_count

    def _append_tree(self, tree, rows):
        for row in rows:
            tree.insert("", tk.END, values=self._tree_values(row))
        tree.yview_moveto(1)

    def export_live_alerts(self):
        if not self.live_alerts:
            messagebox.showerror("No Alerts", "There are no live alerts to export.")
            return
        DEFAULT_LIVE_EXPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        path = filedialog.asksaveasfilename(
            title="Export live alerts",
            initialdir=DEFAULT_LIVE_EXPORT_PATH.parent,
            initialfile=DEFAULT_LIVE_EXPORT_PATH.name,
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        pd.DataFrame(self.live_alerts).to_csv(path, index=False)
        messagebox.showinfo("Export Live Alerts", f"Live alerts exported successfully:\n{path}")

    def clear_live_alerts(self):
        self.live_tree.delete(*self.live_tree.get_children())
        self.live_alerts = []
        self.live_alert_items = {}
        self.live_status.config(text="Live Status: alerts cleared.")

    def _on_close(self):
        if self.live_worker is not None:
            self.live_worker.stop()
        self.destroy()


if __name__ == "__main__":
    app = IDSApp()
    app.mainloop()

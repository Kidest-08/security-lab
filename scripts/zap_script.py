#!/usr/bin/env python3
"""
zap_script.py
Improved GUI wrapper:
- isolates each scan into a new ZAP session (no mixed reports),
- saves a full HTML report and a concise alerts-only HTML summary per scan,
- attractive UI with scan history panel.

Usage:
1. Start ZAP daemon (example):
   /usr/share/zaproxy/zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.disablekey=true &
2. Ensure requests is installed: python3 -m pip install --user requests
3. Run: python3 zap_script.py
"""
import threading
import queue
import time
import os
import webbrowser
from urllib.parse import urlparse, urlunparse
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import requests
import logging
import datetime
import html
import sys

# ---------------- CONFIG ----------------
ZAP_PORT = 8090
ZAP_API_KEY = None   # set your ZAP API key if needed
REPORT_DIR = os.path.expanduser("~/Desktop/Project-Submission/OWASP-ZAP-PROJECT/reports/")
USER_AGENT = "KidestZAPScanner-GUI/1.2"
ZAP_HOST = "127.0.0.1"
ZAP_BASE = f"http://{ZAP_HOST}:{ZAP_PORT}"
# ----------------------------------------

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT})

# ---------------- Helpers ----------------
def now_ts():
    return datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")

def sanitize_filename(s):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in s)[:200]

def normalize_target(target):
    target = target.strip()
    if not target:
        return []
    parsed = urlparse(target)
    candidates = []
    if parsed.scheme in ("http", "https"):
        candidates.append(target)
        other = "https" if parsed.scheme == "http" else "http"
        swapped = urlunparse((other, parsed.netloc or parsed.path, parsed.path if parsed.netloc else "", "", "", ""))
        candidates.append(swapped)
    else:
        candidates.append("http://" + target)
        candidates.append("https://" + target)
    out = []
    seen = set()
    for c in candidates:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out

def quick_probe(url):
    try:
        r = session.head(url, allow_redirects=True, timeout=8, verify=False)
        return True, r.status_code
    except requests.exceptions.SSLError as e:
        return False, f"SSL Error: {e}"
    except requests.exceptions.ConnectionError as e:
        return False, f"Connection Error: {e}"
    except Exception as e:
        return False, f"Error: {e}"

# ---------------- ZAP API Wrappers ----------------
def zap_base():
    return ZAP_BASE

def zap_new_session(zap_url, session_name):
    try:
        endpoint = f"{zap_url}/JSON/core/action/newSession/"
        params = {"name": session_name, "overwrite": "true"}
        if ZAP_API_KEY:
            params["apikey"] = ZAP_API_KEY
        r = session.get(endpoint, params=params, timeout=10)
        r.raise_for_status()
        return True
    except Exception as e:
        logging.warning("Failed to create new session: %s", e)
        return False

def start_zap_spider(zap_url, target_url):
    endpoint = f"{zap_url}/JSON/spider/action/scan/"
    params = {"url": target_url}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=20)
        r.raise_for_status()
        return r.json().get("scan")
    except Exception as e:
        logging.warning("Spider start error: %s", e)
        return None

def get_zap_spider_status(zap_url, scan_id):
    endpoint = f"{zap_url}/JSON/spider/view/status/"
    params = {"scanId": scan_id}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=12)
        r.raise_for_status()
        return r.json().get("status")
    except Exception as e:
        logging.warning("Spider status error: %s", e)
        return None

def start_zap_active_scan(zap_url, target_url):
    endpoint = f"{zap_url}/JSON/ascan/action/scan/"
    params = {"url": target_url}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=20)
        r.raise_for_status()
        return r.json().get("scan")
    except Exception as e:
        logging.warning("Active start error: %s", e)
        return None

def get_zap_active_scan_status(zap_url, scan_id):
    endpoint = f"{zap_url}/JSON/ascan/view/status/"
    params = {"scanId": scan_id}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=12)
        r.raise_for_status()
        return r.json().get("status")
    except Exception as e:
        logging.warning("Active status error: %s", e)
        return None

def generate_full_html_report(zap_url, report_dir, target_url, ts):
    os.makedirs(report_dir, exist_ok=True)
    safe = sanitize_filename(target_url.replace("http://", "").replace("https://", "").replace("/", "_"))
    fname = f"zap_scan_{safe}_{ts}.html"
    path = os.path.join(report_dir, fname)
    endpoint = f"{zap_url}/OTHER/core/other/htmlreport/"
    params = {}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=60)
        r.raise_for_status()
        content = r.text or "<html><body><h2>No content returned by ZAP</h2></body></html>"
    except Exception as e:
        logging.error("Full report generation error: %s", e)
        content = f"<html><body><h2>Report generation failed: {html.escape(str(e))}</h2></body></html>"
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path
    except Exception as e:
        logging.error("Failed to write full report: %s", e)
        return None

def fetch_alerts_for_target(zap_url, target_url):
    endpoint = f"{zap_url}/JSON/core/view/alerts/"
    params = {"url": target_url}
    if ZAP_API_KEY:
        params["apikey"] = ZAP_API_KEY
    try:
        r = session.get(endpoint, params=params, timeout=30)
        r.raise_for_status()
        return r.json().get("alerts", [])
    except Exception as e:
        logging.warning("Failed to fetch alerts: %s", e)
        return []

def generate_alerts_summary(report_dir, target_url, alerts, ts):
    os.makedirs(report_dir, exist_ok=True)
    safe = sanitize_filename(target_url.replace("http://", "").replace("https://", "").replace("/", "_"))
    fname = f"zap_alerts_{safe}_{ts}.html"
    path = os.path.join(report_dir, fname)
    html_parts = [
        "<!doctype html><html><head><meta charset='utf-8'><title>ZAP Alerts Summary</title>",
        "<style>body{font-family:Arial,Helvetica,sans-serif;padding:16px}h1{color:#1f4b99}table{border-collapse:collapse;width:100%}",
        "th,td{border:1px solid #ddd;padding:8px}th{background:#f4f6fb}</style></head><body>",
        f"<h1>ZAP Alerts Summary for {html.escape(target_url)}</h1>",
        f"<p>Generated: {ts} UTC</p>"
    ]
    if not alerts:
        html_parts.append("<p>No alerts found (or failed to fetch alerts).</p>")
    else:
        html_parts.append("<table><thead><tr><th>Risk</th><th>Name</th><th>URL</th><th>Param</th><th>Other Info</th></tr></thead><tbody>")
        for a in alerts:
            risk = html.escape(str(a.get("risk", "")))
            name = html.escape(str(a.get("name", "")))
            url = html.escape(str(a.get("url", "")))
            param = html.escape(str(a.get("param", "")))
            other = html.escape(str(a.get("other", "") or a.get("evidence", "")))
            html_parts.append(f"<tr><td>{risk}</td><td>{name}</td><td style='word-break:break-all'>{url}</td><td>{param}</td><td>{other}</td></tr>")
        html_parts.append("</tbody></table>")
    html_parts.append("</body></html>")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(html_parts))
        return path
    except Exception as e:
        logging.error("Failed to write alerts summary: %s", e)
        return None

# ---------------- Scanner Thread ----------------
class ZapScannerThread(threading.Thread):
    def __init__(self, candidate_urls, queue_messages, force=False):
        super().__init__(daemon=True)
        self.candidate_urls = candidate_urls
        self.queue = queue_messages
        self.force = force
        self.zap_url = zap_base()

    def _put(self, kind, text):
        self.queue.put((kind, text))

    def choose_working_url(self):
        for u in self.candidate_urls:
            ok, info = quick_probe(u)
            if ok:
                self._put("info", f"Probing success: {u} (HTTP {info})")
                return u
            else:
                self._put("warn", f"Probing failed for {u}: {info}")
        self._put("warn", f"No candidate responded; will attempt {self.candidate_urls[0]} anyway.")
        return self.candidate_urls[0]

    def run(self):
        ts = now_ts()
        target_url = self.choose_working_url()
        self._put("info", f"Selected target: {target_url}")

        # Start a new session for isolation
        session_name = f"scan_{sanitize_filename(target_url)}_{ts}"
        ok = zap_new_session(self.zap_url, session_name)
        if ok:
            self._put("info", f"Created new ZAP session: {session_name}")
        else:
            self._put("warn", "Could not create new ZAP session; results may mix.")

        # robots check
        # (we keep force default true in GUI; if not forced, warn/abort)
        # We do not strictly abort here because user asked to force scans
        if not self.force:
            # Check robots politely
            try:
                parsed = urlparse(target_url)
                robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
                r = session.get(robots_url, timeout=8)
                if r.status_code == 200 and "Disallow" in r.text:
                    self._put("warn", "Robots.txt may disallow crawling. Use Force to override.")
                    self._put("done", {"status": "aborted", "target": target_url})
                    return
            except Exception:
                # Cannot read robots; continue but warn
                self._put("warn", "Could not read robots.txt; continuing (but be careful).")

        # Spider
        self._put("info", "Starting spider...")
        spider_id = start_zap_spider(self.zap_url, target_url)
        if not spider_id:
            self._put("warn", "Spider failed to start. Continuing to active scan.")
        else:
            self._put("info", f"Spider ID: {spider_id}")
            for _ in range(0, 300):
                status = get_zap_spider_status(self.zap_url, spider_id)
                if status is None:
                    self._put("warn", "Unable to get spider status (continuing).")
                    break
                try:
                    val = int(status)
                except Exception:
                    val = 0
                self._put("progress_spider", val)
                if val >= 100:
                    break
                time.sleep(2)

        time.sleep(1)

        # Active scan
        self._put("info", "Starting active scan...")
        active_id = start_zap_active_scan(self.zap_url, target_url)
        if not active_id:
            self._put("warn", "Active scan failed to start. Will attempt report generation anyway.")
        else:
            self._put("info", f"Active Scan ID: {active_id}")
            for _ in range(0, 120):
                status = get_zap_active_scan_status(self.zap_url, active_id)
                if status is None:
                    self._put("warn", "Unable to get active status (continuing).")
                    break
                try:
                    val = int(status)
                except Exception:
                    val = 0
                self._put("progress_active", val)
                if val >= 100:
                    break
                time.sleep(5)

        # Always attempt to generate reports (full and summary)
        self._put("info", "Generating reports...")
        full = generate_full_html_report(self.zap_url, REPORT_DIR, target_url, ts)
        alerts = fetch_alerts_for_target(self.zap_url, target_url)
        summary = generate_alerts_summary(REPORT_DIR, target_url, alerts, ts)

        if full or summary:
            self._put("info", "Reports generated.")
            self._put("done", {"status": "ok", "report_full": full, "report_summary": summary, "target": target_url})
        else:
            self._put("error", "Report generation failed.")
            self._put("done", {"status": "fail", "target": target_url})

# ---------------- GUI ----------------
class ZapGuiApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ZAP GUI Scanner — Isolated Scans & History")
        self.geometry("1000x640")
        self.minsize(900, 600)

        # ttk style
        style = ttk.Style(self)
        style.configure("TButton", padding=6)
        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Small.TLabel", font=("Segoe UI", 9))

        self.queue = queue.Queue()
        self.scanner_thread = None
        self.last_reports = {}

        # Top input panel
        top = ttk.Frame(self, padding=10)
        top.pack(side=tk.TOP, fill=tk.X)
        ttk.Label(top, text="Target URL or hostname:", style="Header.TLabel").pack(side=tk.LEFT)
        self.url_var = tk.StringVar()
        self.url_entry = ttk.Entry(top, textvariable=self.url_var, width=60)
        self.url_entry.pack(side=tk.LEFT, padx=8)
        ttk.Button(top, text="Browse...", command=self.browse_file).pack(side=tk.LEFT, padx=4)
        self.force_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="Force (ignore robots.txt) — for labs only", variable=self.force_var).pack(side=tk.LEFT, padx=8)

        ttk.Button(top, text="Start Scan", command=self.start_scan).pack(side=tk.RIGHT, padx=6)
        ttk.Button(top, text="Quit", command=self.quit).pack(side=tk.RIGHT, padx=6)

        # Main panes: left = log/progress, right = scan history
        main = ttk.Frame(self, padding=8)
        main.pack(fill=tk.BOTH, expand=True)

        left = ttk.Frame(main)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Progress bars and logs
        pb_frame = ttk.LabelFrame(left, text="Progress", padding=8)
        pb_frame.pack(fill=tk.X, padx=6, pady=6)
        ttk.Label(pb_frame, text="Spider:").grid(row=0, column=0, sticky=tk.W)
        self.spider_pb = ttk.Progressbar(pb_frame, length=480, maximum=100)
        self.spider_pb.grid(row=0, column=1, padx=6, pady=3)
        ttk.Label(pb_frame, text="Active Scan:").grid(row=1, column=0, sticky=tk.W)
        self.active_pb = ttk.Progressbar(pb_frame, length=480, maximum=100)
        self.active_pb.grid(row=1, column=1, padx=6, pady=3)

        log_frame = ttk.LabelFrame(left, text="Log", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        self.log_text = tk.Text(log_frame, height=18, wrap=tk.WORD, state=tk.DISABLED, bg="#0f1720", fg="#e6eef8")
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Right pane: history
        right = ttk.Frame(main)
        right.pack(side=tk.RIGHT, fill=tk.Y)

        hist_frame = ttk.LabelFrame(right, text="Scan History", padding=8)
        hist_frame.pack(fill=tk.Y, padx=6, pady=6)

        columns = ("target", "status", "summary", "full")
        self.tree = ttk.Treeview(hist_frame, columns=columns, show="headings", height=20)
        self.tree.heading("target", text="Target")
        self.tree.heading("status", text="Status")
        self.tree.heading("summary", text="Alerts Summary")
        self.tree.heading("full", text="Full Report")
        self.tree.column("target", width=220)
        self.tree.column("status", width=90, anchor="center")
        self.tree.column("summary", width=160)
        self.tree.column("full", width=160)
        self.tree.pack(side=tk.TOP, fill=tk.Y, expand=True)

        # Buttons under history
        hist_btns = ttk.Frame(right)
        hist_btns.pack(fill=tk.X, pady=6)
        ttk.Button(hist_btns, text="Open Selected Summary", command=self.open_selected_summary).pack(side=tk.LEFT, padx=4)
        ttk.Button(hist_btns, text="Open Selected Full", command=self.open_selected_full).pack(side=tk.LEFT, padx=4)
        ttk.Button(hist_btns, text="Clear History", command=self.clear_history).pack(side=tk.LEFT, padx=4)

        self.after(200, self._poll_queue)

    def browse_file(self):
        file = filedialog.askopenfilename(title="Select a file with a URL",
                                          filetypes=[("Text files","*.txt"),("All files","*.*")])
        if file:
            try:
                with open(file, "r", encoding="utf-8") as fh:
                    first = fh.readline().strip()
                    if first:
                        self.url_var.set(first)
            except Exception as e:
                messagebox.showerror("Error", f"Could not read file: {e}")

    def append_log(self, text, kind="info"):
        self.log_text.configure(state=tk.NORMAL)
        prefix = ""
        if kind == "error":
            prefix = "[ERROR] "
        elif kind == "warn":
            prefix = "[WARN] "
        elif kind == "info":
            prefix = "[INFO] "
        self.log_text.insert(tk.END, f"{prefix}{text}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def start_scan(self):
        raw = self.url_var.get().strip()
        if not raw:
            messagebox.showwarning("Input required", "Enter a target (e.g. gogle.com or http://gogle.com).")
            return
        candidates = normalize_target(raw)
        if not candidates:
            messagebox.showwarning("Invalid input", "Could not parse that input.")
            return

        if not self.force_var.get():
            answer = messagebox.askyesno("Permission", "Do you confirm you OWN this site or have permission to scan it?")
            if not answer:
                return

        self.start_btn_state(False)
        self.spider_pb['value'] = 0
        self.active_pb['value'] = 0
        self.append_log(f"Queued scan for: {', '.join(candidates)}", "info")

        thread = ZapScannerThread(candidates, self.queue, force=self.force_var.get())
        thread.start()

    def start_btn_state(self, enabled: bool):
        # find Start button by text (simple)
        for w in self.winfo_children():
            pass
        # Instead set focus to entry and leave Start enabled/disabled by widget state in top panel
        # We'll simply enable/disable the entry and rely on user not to spam start
        self.url_entry.config(state="normal" if enabled else "disabled")

    def _poll_queue(self):
        try:
            while True:
                kind, content = self.queue.get_nowait()
                if kind == "progress_spider":
                    try:
                        val = int(content)
                    except Exception:
                        val = 0
                    self.spider_pb['value'] = val
                elif kind == "progress_active":
                    try:
                        val = int(content)
                    except Exception:
                        val = 0
                    self.active_pb['value'] = val
                elif kind == "info":
                    self.append_log(content, "info")
                elif kind == "warn":
                    self.append_log(content, "warn")
                elif kind == "error":
                    self.append_log(content, "error")
                elif kind == "done":
                    st = content.get("status")
                    tgt = content.get("target")
                    full = content.get("report_full")
                    summ = content.get("report_summary")
                    if st == "ok":
                        self.append_log(f"Scan complete: {tgt} — reports saved.", "info")
                        # add to history
                        iid = self.tree.insert("", tk.END, values=(tgt, "OK", summ or "-", full or "-"))
                        self.last_reports[iid] = {"summary": summ, "full": full}
                        # open summary automatically if present
                        if summ and os.path.exists(summ):
                            try:
                                webbrowser.open(f"file://{summ}")
                            except Exception:
                                pass
                    elif st == "aborted":
                        self.append_log(f"Scan aborted for {tgt}.", "warn")
                        iid = self.tree.insert("", tk.END, values=(tgt, "ABORTED", "-", "-"))
                        self.last_reports[iid] = {"summary": None, "full": None}
                    else:
                        self.append_log(f"Scan finished with errors for {tgt}.", "warn")
                        iid = self.tree.insert("", tk.END, values=(tgt, "ERROR", summ or "-", full or "-"))
                        self.last_reports[iid] = {"summary": summ, "full": full}
                    # re-enable entry
                    self.url_entry.config(state="normal")
                else:
                    self.append_log(str(content))
        except queue.Empty:
            pass
        self.after(200, self._poll_queue)

    def open_selected_summary(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select a scan in history.")
            return
        iid = sel[0]
        rep = self.last_reports.get(iid, {}).get("summary")
        if rep and os.path.exists(rep):
            webbrowser.open(f"file://{rep}")
        else:
            messagebox.showinfo("Not available", "Summary report not available for this selection.")

    def open_selected_full(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select a scan in history.")
            return
        iid = sel[0]
        rep = self.last_reports.get(iid, {}).get("full")
        if rep and os.path.exists(rep):
            webbrowser.open(f"file://{rep}")
        else:
            messagebox.showinfo("Not available", "Full report not available for this selection.")

    def clear_history(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.last_reports.clear()
        self.append_log("Cleared scan history.", "info")

def main():
    # quick check ZAP reachable
    try:
        r = session.get(f"{ZAP_BASE}/JSON/core/view/version/", timeout=4)
        if r.status_code != 200:
            print("Warning: Unable to talk to ZAP API. Start ZAP daemon and ensure API enabled.", file=sys.stderr)
    except Exception:
        print("Warning: Unable to contact ZAP. Start ZAP daemon first (see README).", file=sys.stderr)

    app = ZapGuiApp()
    app.mainloop()

if __name__ == "__main__":
    main()

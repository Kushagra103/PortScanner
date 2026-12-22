import socket
import threading
import time
import queue
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import ttk, messagebox, filedialog

# ---------------------------
# Service Map (extend freely)
# ---------------------------
COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    3306: 'MySQL', 3389: 'RDP', 5900: 'VNC', 8080: 'HTTP-Alt'
}

# Keep this below the OS file-descriptor limit (macOS default is ~256).
DEFAULT_MAX_WORKERS = 150
PROGRESS_EVERY = 50


# ---------------------------
# Scanner Worker
# ---------------------------
class PortScanner:
    """Scans a TCP port range. Results are reported through result_queue.

    Message types put on result_queue (type, a, b):
        ('resolved', ip, None)          target resolved to this IP
        ('open', port, service)         an open port was found
        ('error', port, message)        a socket error occurred on this port
        ('progress', scanned, total)    periodic progress update
        ('fatal', message, None)        scan could not start (e.g. DNS failure)
        ('done', was_stopped, None)     always the last message
    """

    def __init__(self, target, start_port, end_port,
                 timeout=0.5, max_workers=DEFAULT_MAX_WORKERS):
        self.target = target
        self.ip = None
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.max_workers = max_workers
        self._stop_event = threading.Event()

        self.total_ports = max(0, end_port - start_port + 1)
        self.scanned_count = 0
        self.open_ports = []            # list[(port, service)]
        self.errors = 0
        self._lock = threading.Lock()
        self.result_queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    def resolve_target(self):
        """Resolve the target once so we don't do a DNS lookup per port."""
        self.ip = socket.gethostbyname(self.target)
        return self.ip

    def _scan_port(self, port):
        if self._stop_event.is_set():
            return
        try:
            # 'with' guarantees the socket is closed even if connect_ex raises
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                if s.connect_ex((self.ip, port)) == 0:
                    service = COMMON_PORTS.get(port, 'Unknown')
                    with self._lock:
                        self.open_ports.append((port, service))
                    self.result_queue.put(('open', port, service))
        except OSError as e:
            with self._lock:
                self.errors += 1
            self.result_queue.put(('error', port, str(e)))
        finally:
            # Read the counter inside the lock so progress values stay consistent
            with self._lock:
                self.scanned_count += 1
                count = self.scanned_count
            if count % PROGRESS_EVERY == 0 or count == self.total_ports:
                self.result_queue.put(('progress', count, self.total_ports))

    def run(self):
        try:
            try:
                ip = self.resolve_target()
            except OSError as e:
                self.result_queue.put(
                    ('fatal', f"Failed to resolve target '{self.target}'.\n{e}", None))
                return

            self.result_queue.put(('resolved', ip, None))

            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                for port in range(self.start_port, self.end_port + 1):
                    if self._stop_event.is_set():
                        break
                    executor.submit(self._scan_port, port)
            # leaving the 'with' block waits for all submitted tasks to finish
        finally:
            # Always sent last, so the GUI knows exactly when the scan is over
            self.result_queue.put(('done', self._stop_event.is_set(), None))


# ---------------------------
# Tkinter GUI (minimal inputs)
# ---------------------------
class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Port Scanner - Minimal GUI")
        self.geometry("720x560")
        self.minsize(680, 500)

        self.scanner_thread = None
        self.scanner = None
        self.start_time = None
        self.scanning = False
        self._scan_failed = False
        self.poll_after_ms = 40

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build_ui(self):
        # --- Top Frame: Inputs (Only 3 fields) ---
        frm_top = ttk.LabelFrame(self, text="Scan Settings")
        frm_top.pack(fill="x", padx=10, pady=10)

        ttk.Label(frm_top, text="Target (IP / Hostname):").grid(row=0, column=0, padx=8, pady=8, sticky="e")
        self.ent_target = ttk.Entry(frm_top, width=36)
        self.ent_target.grid(row=0, column=1, padx=8, pady=8, sticky="w")

        ttk.Label(frm_top, text="Start Port:").grid(row=0, column=2, padx=8, pady=8, sticky="e")
        self.ent_start = ttk.Entry(frm_top, width=10)
        self.ent_start.insert(0, "1")
        self.ent_start.grid(row=0, column=3, padx=8, pady=8, sticky="w")

        ttk.Label(frm_top, text="End Port:").grid(row=0, column=4, padx=8, pady=8, sticky="e")
        self.ent_end = ttk.Entry(frm_top, width=10)
        self.ent_end.insert(0, "1024")
        self.ent_end.grid(row=0, column=5, padx=8, pady=8, sticky="w")

        self.btn_start = ttk.Button(frm_top, text="Start Scan", command=self.start_scan)
        self.btn_start.grid(row=1, column=4, padx=8, pady=8, sticky="e")

        self.btn_stop = ttk.Button(frm_top, text="Stop", command=self.stop_scan, state="disabled")
        self.btn_stop.grid(row=1, column=5, padx=8, pady=8, sticky="w")

        ttk.Label(
            frm_top,
            text="Only scan systems you own or have permission to test.",
            foreground="gray",
        ).grid(row=1, column=0, columnspan=4, padx=8, pady=8, sticky="w")

        for i in range(6):
            frm_top.grid_columnconfigure(i, weight=1)

        # --- Progress / Status ---
        frm_status = ttk.LabelFrame(self, text="Status")
        frm_status.pack(fill="x", padx=10, pady=(0, 10))

        self.var_status = tk.StringVar(value="Idle")
        self.lbl_status = ttk.Label(frm_status, textvariable=self.var_status)
        self.lbl_status.pack(side="left", padx=10, pady=8)

        self.var_elapsed = tk.StringVar(value="Elapsed: 0.00s")
        self.lbl_elapsed = ttk.Label(frm_status, textvariable=self.var_elapsed)
        self.lbl_elapsed.pack(side="right", padx=10, pady=8)

        self.progress = ttk.Progressbar(frm_status, orient="horizontal", mode="determinate")
        self.progress.pack(fill="x", padx=10, pady=(0, 10))

        # --- Results (text + both scrollbars live in the same frame) ---
        frm_results = ttk.LabelFrame(self, text="Open Ports")
        frm_results.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        frm_results.grid_rowconfigure(0, weight=1)
        frm_results.grid_columnconfigure(0, weight=1)

        self.txt_results = tk.Text(frm_results, height=16, wrap="none")
        self.txt_results.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=(10, 0))

        yscroll = ttk.Scrollbar(frm_results, orient="vertical", command=self.txt_results.yview)
        yscroll.grid(row=0, column=1, sticky="ns", pady=(10, 0), padx=(0, 10))

        xscroll = ttk.Scrollbar(frm_results, orient="horizontal", command=self.txt_results.xview)
        xscroll.grid(row=1, column=0, sticky="ew", padx=(10, 0), pady=(0, 10))

        self.txt_results.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

        # --- Bottom Buttons ---
        frm_bottom = ttk.Frame(self)
        frm_bottom.pack(fill="x", padx=10, pady=(0, 12))

        self.btn_clear = ttk.Button(frm_bottom, text="Clear", command=self.clear_results)
        self.btn_clear.pack(side="left")

        self.btn_save = ttk.Button(frm_bottom, text="Save Results", command=self.save_results, state="disabled")
        self.btn_save.pack(side="right")

    # -----------------------
    # Control Handlers
    # -----------------------
    def start_scan(self):
        if self.scanning:
            messagebox.showinfo("Scanner", "A scan is already running.")
            return

        target = self.ent_target.get().strip()
        if not target:
            messagebox.showerror("Input Error", "Please enter a target IP or hostname.")
            return

        try:
            start_port = int(self.ent_start.get().strip())
            end_port = int(self.ent_end.get().strip())
        except ValueError:
            messagebox.showerror("Input Error", "Ports must be integers.")
            return

        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
            messagebox.showerror("Input Error", "Port range must be within 1–65535 and start ≤ end.")
            return

        # Internal defaults (not shown in UI)
        self.scanner = PortScanner(target, start_port, end_port,
                                   timeout=0.5, max_workers=DEFAULT_MAX_WORKERS)

        self.txt_results.delete("1.0", tk.END)
        self.append_text(f"Target: {target}\n")
        self.append_text(f"Range: {start_port}-{end_port}\n\n")

        self.scanning = True
        self._scan_failed = False
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_save.configure(state="disabled")
        self.btn_clear.configure(state="disabled")
        self.clear_progress()

        self.start_time = time.time()
        self.var_status.set("Scanning...")
        self.update_elapsed()

        # DNS resolution happens inside run(), off the UI thread
        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()

        self.after(self.poll_after_ms, self.poll_results)

    def stop_scan(self):
        if self.scanner and self.scanning:
            self.scanner.stop()
            self.btn_stop.configure(state="disabled")
            self.var_status.set("Stopping...")

    def clear_results(self):
        if self.scanning:
            return
        self.txt_results.delete("1.0", tk.END)
        self.clear_progress()
        self.var_status.set("Idle")
        self.var_elapsed.set("Elapsed: 0.00s")
        self.btn_save.configure(state="disabled")

    def save_results(self):
        if not self.scanner or not self.scanner.open_ports:
            messagebox.showinfo("Save Results", "No open ports to save.")
            return

        default_name = f"open_ports_{int(time.time())}.txt"
        file_path = filedialog.asksaveasfilename(
            title="Save results",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if not file_path:
            return

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(f"Target: {self.scanner.target} ({self.scanner.ip})\n")
                f.write("Open Ports:\n")
                for port, service in sorted(self.scanner.open_ports, key=lambda x: x[0]):
                    f.write(f"Port {port} ({service}) is open\n")
            messagebox.showinfo("Saved", f"Results saved to:\n{file_path}")
        except OSError as e:
            messagebox.showerror("Save Error", f"Failed to save file.\n{e}")

    def on_close(self):
        if self.scanner and self.scanning:
            self.scanner.stop()
        self.destroy()

    # -----------------------
    # UI Helpers
    # -----------------------
    def append_text(self, text):
        self.txt_results.insert(tk.END, text)
        self.txt_results.see(tk.END)

    def clear_progress(self):
        self.progress.configure(value=0, maximum=1)

    def update_elapsed(self):
        if self.scanning and self.start_time:
            elapsed = time.time() - self.start_time
            self.var_elapsed.set(f"Elapsed: {elapsed:.2f}s")
            self.after(200, self.update_elapsed)

    def poll_results(self):
        if not self.scanner:
            return

        finished, stopped = False, False
        try:
            while True:
                msg_type, a, b = self.scanner.result_queue.get_nowait()
                if msg_type == 'resolved':
                    self.append_text(f"Resolved IP: {a}\n\n")
                elif msg_type == 'open':
                    self.append_text(f"[+] Port {a} ({b}) is open\n")
                elif msg_type == 'progress':
                    self.progress.configure(maximum=max(b, 1), value=a)
                    if not self.scanner._stop_event.is_set():
                        self.var_status.set(f"Scanning... {a}/{b}")
                elif msg_type == 'fatal':
                    self._scan_failed = True
                    messagebox.showerror("Resolution Error", a)
                elif msg_type == 'done':
                    finished, stopped = True, a
                # 'error' messages are counted in scanner.errors and reported at the end
        except queue.Empty:
            pass

        if not finished:
            # Keep polling until 'done' is actually received (not until the thread dies),
            # so no results are ever lost at the end of a scan.
            self.after(self.poll_after_ms, self.poll_results)
            return

        self._finish_scan(stopped)

    def _finish_scan(self, stopped):
        total_open = len(self.scanner.open_ports)

        if self._scan_failed:
            self.var_status.set("Failed")
        else:
            self.append_text(f"\nScan {'stopped' if stopped else 'complete'}.\n")
            self.append_text(f"Open ports found: {total_open}\n")
            if self.scanner.errors:
                self.append_text(
                    f"Socket errors: {self.scanner.errors} "
                    "(results may be incomplete; try a smaller range)\n")
            self.var_status.set("Stopped" if stopped else "Completed")

        if self.start_time:
            self.var_elapsed.set(f"Elapsed: {time.time() - self.start_time:.2f}s")

        self.scanning = False
        self.start_time = None
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.btn_clear.configure(state="normal")
        self.btn_save.configure(state="normal" if total_open else "disabled")


def main():
    app = ScannerGUI()
    try:
        app.mainloop()
    except KeyboardInterrupt:
        print("\nExiting scanner.")


if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""
File Integrity Monitoring System (FIM)
======================================
A cybersecurity tool that monitors files for unauthorized changes
using SHA256 hashing. Detects modifications, deletions, and new files.

Author: FIM Tool
License: MIT (Educational Use)
"""

import os
import hashlib
import json
import tkinter as tk
from tkinter import filedialog, scrolledtext, ttk
from datetime import datetime


# ──────────────────────────────────────────────
#  CORE HASHING & BASELINE LOGIC
# ──────────────────────────────────────────────

BASELINE_FILE = "baseline.json"
IGNORE_PREFIXES = (".", "~", "__pycache__")  # skip hidden/temp files


def should_ignore(filename: str) -> bool:
    """Return True if the file should be skipped (hidden, temp, etc.)."""
    return any(filename.startswith(p) for p in IGNORE_PREFIXES)


def compute_sha256(filepath: str) -> str | None:
    """
    Read a file in chunks and return its SHA256 hex digest.
    Returns None if the file cannot be read (permission error, etc.).
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (OSError, PermissionError):
        return None


def scan_directory(folder: str) -> dict:
    """
    Walk a directory tree and compute SHA256 hashes for every file.
    Returns a dict: { relative_path: sha256_hash }
    """
    snapshot = {}
    for root, dirs, files in os.walk(folder):
        # Filter out hidden directories in-place
        dirs[:] = [d for d in dirs if not should_ignore(d)]
        for filename in files:
            if should_ignore(filename):
                continue
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, folder)
            digest = compute_sha256(full_path)
            if digest:
                snapshot[rel_path] = digest
    return snapshot


def save_baseline(snapshot: dict, folder: str) -> str:
    """
    Persist the snapshot as JSON.  Saves alongside the monitored folder.
    Returns the path to the saved baseline file.
    """
    baseline_path = os.path.join(folder, BASELINE_FILE)
    payload = {
        "timestamp": datetime.now().isoformat(),
        "monitored_folder": folder,
        "files": snapshot,
    }
    with open(baseline_path, "w") as f:
        json.dump(payload, f, indent=2)
    return baseline_path


def load_baseline(folder: str) -> dict | None:
    """
    Load a previously saved baseline JSON.
    Returns the files dict, or None if no baseline exists.
    """
    baseline_path = os.path.join(folder, BASELINE_FILE)
    if not os.path.exists(baseline_path):
        return None
    with open(baseline_path, "r") as f:
        data = json.load(f)
    return data.get("files", {})


def compare_snapshots(baseline: dict, current: dict) -> dict:
    """
    Diff two snapshots and categorise every change.
    Returns:
        {
            "modified": [...],
            "deleted":  [...],
            "new":      [...],
        }
    """
    baseline_keys = set(baseline.keys())
    current_keys  = set(current.keys())

    modified = [
        f for f in baseline_keys & current_keys
        if baseline[f] != current[f]
    ]
    deleted = list(baseline_keys - current_keys)
    new     = list(current_keys  - baseline_keys)

    return {"modified": sorted(modified),
            "deleted":  sorted(deleted),
            "new":      sorted(new)}


# ──────────────────────────────────────────────
#  GUI APPLICATION
# ──────────────────────────────────────────────

class FIMApp(tk.Tk):
    """Main application window for the File Integrity Monitor."""

    # ── Colour palette ──
    BG_DARK   = "#0d1117"   # GitHub-dark background
    BG_PANEL  = "#161b22"   # slightly lighter panel
    BG_TERM   = "#0d1117"   # terminal area
    FG_MAIN   = "#c9d1d9"   # primary text
    FG_DIM    = "#8b949e"   # secondary / label text
    ACCENT    = "#58a6ff"   # blue accent (buttons, highlights)
    GREEN     = "#3fb950"   # safe / new file
    RED       = "#f85149"   # modified / deleted
    YELLOW    = "#d29922"   # warning / new file added
    BORDER    = "#30363d"   # subtle border

    def __init__(self):
        super().__init__()
        self.title("File Integrity Monitor  |  FIM v1.0")
        self.geometry("860x620")
        self.resizable(True, True)
        self.configure(bg=self.BG_DARK)

        self.selected_folder = tk.StringVar(value="No folder selected")
        self._build_ui()

    # ── UI construction ──────────────────────────────────────────────

    def _build_ui(self):
        """Assemble all widgets."""
        self._build_header()
        self._build_folder_row()
        self._build_action_bar()
        self._build_output_area()
        self._build_statusbar()

    def _build_header(self):
        hdr = tk.Frame(self, bg=self.BG_PANEL, height=56)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        # Icon label (unicode shield)
        icon = tk.Label(hdr, text="🛡", font=("Segoe UI Emoji", 22),
                        bg=self.BG_PANEL, fg=self.ACCENT)
        icon.pack(side="left", padx=(18, 6), pady=8)

        title = tk.Label(hdr, text="File Integrity Monitor",
                         font=("Consolas", 16, "bold"),
                         bg=self.BG_PANEL, fg=self.FG_MAIN)
        title.pack(side="left", pady=8)

        sub = tk.Label(hdr, text="SHA-256 | Real-time Tampering Detection",
                       font=("Consolas", 9),
                       bg=self.BG_PANEL, fg=self.FG_DIM)
        sub.pack(side="left", padx=12, pady=(14, 0))

        # Separator line under header
        sep = tk.Frame(self, bg=self.BORDER, height=1)
        sep.pack(fill="x")

    def _build_folder_row(self):
        row = tk.Frame(self, bg=self.BG_DARK, pady=12)
        row.pack(fill="x", padx=18)

        lbl = tk.Label(row, text="TARGET FOLDER",
                       font=("Consolas", 8, "bold"),
                       bg=self.BG_DARK, fg=self.FG_DIM)
        lbl.pack(anchor="w")

        inner = tk.Frame(row, bg=self.BG_PANEL,
                         highlightbackground=self.BORDER,
                         highlightthickness=1)
        inner.pack(fill="x", pady=(4, 0))

        path_lbl = tk.Label(inner, textvariable=self.selected_folder,
                            font=("Consolas", 10),
                            bg=self.BG_PANEL, fg=self.ACCENT,
                            anchor="w", padx=10, pady=6)
        path_lbl.pack(side="left", fill="x", expand=True)

        btn_browse = self._make_button(inner, "📂  Select Folder",
                                       self._browse_folder, width=16)
        btn_browse.pack(side="right", padx=6, pady=5)

    def _build_action_bar(self):
        bar = tk.Frame(self, bg=self.BG_DARK)
        bar.pack(fill="x", padx=18, pady=(0, 12))

        self._make_button(bar, "⚡  Create Baseline",
                          self._create_baseline, width=20).pack(side="left", padx=(0, 10))

        self._make_button(bar, "🔍  Scan & Compare",
                          self._scan_and_compare, width=20,
                          highlight=True).pack(side="left", padx=(0, 10))

        self._make_button(bar, "🗑  Clear Output",
                          self._clear_output, width=14,
                          secondary=True).pack(side="right")

    def _build_output_area(self):
        frame = tk.Frame(self, bg=self.BG_DARK, padx=18)
        frame.pack(fill="both", expand=True)

        lbl = tk.Label(frame, text="SCAN OUTPUT",
                       font=("Consolas", 8, "bold"),
                       bg=self.BG_DARK, fg=self.FG_DIM)
        lbl.pack(anchor="w")

        # Scrolled text widget acting as a terminal
        self.output = scrolledtext.ScrolledText(
            frame,
            font=("Consolas", 10),
            bg=self.BG_TERM,
            fg=self.FG_MAIN,
            insertbackground=self.ACCENT,
            relief="flat",
            highlightbackground=self.BORDER,
            highlightthickness=1,
            state="disabled",
            wrap="word",
            padx=10,
            pady=10,
        )
        self.output.pack(fill="both", expand=True, pady=(4, 10))

        # Define colour tags
        self.output.tag_config("header",   foreground=self.ACCENT,  font=("Consolas", 10, "bold"))
        self.output.tag_config("ok",       foreground=self.GREEN)
        self.output.tag_config("modified", foreground=self.RED,    font=("Consolas", 10, "bold"))
        self.output.tag_config("deleted",  foreground=self.RED)
        self.output.tag_config("new",      foreground=self.YELLOW)
        self.output.tag_config("dim",      foreground=self.FG_DIM)
        self.output.tag_config("error",    foreground=self.RED,    font=("Consolas", 10, "bold"))
        self.output.tag_config("section",  foreground=self.FG_DIM)

    def _build_statusbar(self):
        self.status_var = tk.StringVar(value="Ready — select a folder to begin.")
        bar = tk.Frame(self, bg=self.BG_PANEL,
                       highlightbackground=self.BORDER,
                       highlightthickness=1)
        bar.pack(fill="x", side="bottom")

        dot = tk.Label(bar, text="●", font=("Consolas", 10),
                       bg=self.BG_PANEL, fg=self.GREEN)
        dot.pack(side="left", padx=(10, 4), pady=4)
        self.status_dot = dot

        tk.Label(bar, textvariable=self.status_var,
                 font=("Consolas", 9),
                 bg=self.BG_PANEL, fg=self.FG_DIM,
                 anchor="w").pack(side="left", pady=4)

        tk.Label(bar, text="FIM v1.0  |  SHA-256",
                 font=("Consolas", 9),
                 bg=self.BG_PANEL, fg=self.FG_DIM).pack(side="right", padx=10)

    # ── Widget factory ───────────────────────────────────────────────

    def _make_button(self, parent, text, command,
                     width=12, highlight=False, secondary=False):
        """Create a styled flat button."""
        if highlight:
            bg, fg, abg = "#1f6feb", "#ffffff", "#388bfd"
        elif secondary:
            bg, fg, abg = self.BG_PANEL, self.FG_DIM, self.BORDER
        else:
            bg, fg, abg = "#21262d", self.FG_MAIN, "#30363d"

        btn = tk.Button(
            parent, text=text, command=command,
            font=("Consolas", 9, "bold"),
            bg=bg, fg=fg,
            activebackground=abg, activeforeground=fg,
            relief="flat", cursor="hand2",
            width=width, padx=8, pady=6,
            bd=0, highlightthickness=0,
        )
        return btn

    # ── Output helpers ───────────────────────────────────────────────

    def _write(self, text: str, tag: str = ""):
        """Append coloured text to the output box."""
        self.output.configure(state="normal")
        if tag:
            self.output.insert("end", text, tag)
        else:
            self.output.insert("end", text)
        self.output.see("end")
        self.output.configure(state="disabled")
        self.update_idletasks()

    def _write_line(self, text: str = "", tag: str = ""):
        self._write(text + "\n", tag)

    def _write_separator(self):
        self._write_line("─" * 70, "section")

    def _set_status(self, msg: str, ok: bool = True):
        self.status_var.set(msg)
        self.status_dot.configure(fg=self.GREEN if ok else self.RED)

    def _clear_output(self):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self._set_status("Output cleared.")

    # ── Timestamp helper ─────────────────────────────────────────────

    @staticmethod
    def _ts() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ── Button callbacks ─────────────────────────────────────────────

    def _browse_folder(self):
        folder = filedialog.askdirectory(title="Select folder to monitor")
        if folder:
            self.selected_folder.set(folder)
            self._set_status(f"Folder selected: {folder}")
            self._write_line(f"[{self._ts()}] Target folder set: {folder}", "dim")

    def _create_baseline(self):
        folder = self.selected_folder.get()
        if folder == "No folder selected":
            self._write_line("[!] Please select a folder first.", "error")
            self._set_status("No folder selected.", ok=False)
            return

        self._write_separator()
        self._write_line(f"[{self._ts()}] ⚡ Creating baseline …", "header")
        self._write_line(f"    Scanning: {folder}", "dim")

        snapshot = scan_directory(folder)
        baseline_path = save_baseline(snapshot, folder)

        self._write_line(f"    Files hashed : {len(snapshot)}", "ok")
        self._write_line(f"    Baseline saved to: {baseline_path}", "dim")
        self._write_line(f"[{self._ts()}] ✔  Baseline created successfully.", "ok")
        self._set_status(f"Baseline created — {len(snapshot)} files hashed.")

    def _scan_and_compare(self):
        folder = self.selected_folder.get()
        if folder == "No folder selected":
            self._write_line("[!] Please select a folder first.", "error")
            self._set_status("No folder selected.", ok=False)
            return

        self._write_separator()
        self._write_line(f"[{self._ts()}] 🔍 Starting integrity scan …", "header")

        # Load baseline
        baseline = load_baseline(folder)
        if baseline is None:
            self._write_line("[!] No baseline found. Run 'Create Baseline' first.", "error")
            self._set_status("No baseline found.", ok=False)
            return

        # Current snapshot
        current = scan_directory(folder)
        # Exclude the baseline file itself from comparison
        current.pop(BASELINE_FILE, None)
        baseline.pop(BASELINE_FILE, None)

        changes = compare_snapshots(baseline, current)
        total_changes = sum(len(v) for v in changes.values())

        # ── Report results ──
        self._write_line(f"    Baseline files : {len(baseline)}", "dim")
        self._write_line(f"    Current files  : {len(current)}", "dim")
        self._write_separator()

        # Modified
        if changes["modified"]:
            self._write_line(f"  ⚠  MODIFIED FILES ({len(changes['modified'])}):", "modified")
            for f in changes["modified"]:
                self._write_line(f"     [MODIFIED]  {f}", "modified")
        else:
            self._write_line("  ✔  No modified files.", "ok")

        # Deleted
        if changes["deleted"]:
            self._write_line(f"\n  ✖  DELETED FILES ({len(changes['deleted'])}):", "deleted")
            for f in changes["deleted"]:
                self._write_line(f"     [DELETED]   {f}", "deleted")
        else:
            self._write_line("  ✔  No deleted files.", "ok")

        # New
        if changes["new"]:
            self._write_line(f"\n  ➕  NEW FILES ({len(changes['new'])}):", "new")
            for f in changes["new"]:
                self._write_line(f"     [NEW]       {f}", "new")
        else:
            self._write_line("  ✔  No new files.", "ok")

        # Summary
        self._write_separator()
        if total_changes == 0:
            self._write_line(f"[{self._ts()}] ✅  CLEAN — No integrity violations detected.", "ok")
            self._set_status("Scan complete — no changes detected.")
        else:
            self._write_line(
                f"[{self._ts()}] 🚨  ALERT — {total_changes} change(s) detected!", "error"
            )
            self._set_status(f"Scan complete — {total_changes} change(s) found!", ok=False)

        # Log to file
        self._log_to_file(folder, changes)

    # ── Change log ───────────────────────────────────────────────────

    def _log_to_file(self, folder: str, changes: dict):
        """Append scan results to fim_log.txt inside the monitored folder."""
        log_path = os.path.join(folder, "fim_log.txt")
        ts = self._ts()
        try:
            with open(log_path, "a") as log:
                log.write(f"\n{'='*60}\n")
                log.write(f"FIM Scan — {ts}\n")
                log.write(f"{'='*60}\n")
                for cat, files in changes.items():
                    if files:
                        log.write(f"\n[{cat.upper()}]\n")
                        for f in files:
                            log.write(f"  {f}\n")
                if not any(changes.values()):
                    log.write("  No changes detected.\n")
            self._write_line(f"    Log appended: {log_path}", "dim")
        except OSError as e:
            self._write_line(f"[!] Could not write log: {e}", "error")


# ──────────────────────────────────────────────
#  ENTRY POINT
# ──────────────────────────────────────────────

if __name__ == "__main__":
    app = FIMApp()
    app.mainloop()

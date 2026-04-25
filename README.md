# 🛡️ File Integrity Monitoring System (FIM)

> A Python-based cybersecurity tool that detects unauthorized file changes using SHA-256 hashing — with a clean dark-themed GUI.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux-orange?style=flat-square&logo=linux)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Blue%20Team%20%7C%20SOC-blueviolet?style=flat-square)

---

## 📌 What Is This?

A **File Integrity Monitor (FIM)** is a core defensive security control used in SOC environments, SIEM pipelines, and compliance frameworks (PCI-DSS, HIPAA, ISO 27001). It works by generating cryptographic hashes of files at a known-good state (the "baseline"), then periodically comparing the live file system against that baseline to detect:

- **Modified files** — content was changed
- **Deleted files** — files were removed
- **New files** — unknown files were introduced

This project implements FIM in pure Python with a professional dark-themed Tkinter GUI, timestamped logging, and colour-coded alerts.

---

## 🔍 How It Works

```
┌─────────────────────────────────────────────────────┐
│                  FIM WORKFLOW                        │
│                                                      │
│  1. Select folder to monitor                         │
│                                                      │
│  2. CREATE BASELINE                                  │
│     ├── Walk directory tree                          │
│     ├── Compute SHA-256 for every file               │
│     └── Save { filepath: hash } → baseline.json      │
│                                                      │
│  3. SCAN & COMPARE  (run at any time after)          │
│     ├── Re-hash all current files                    │
│     ├── Load baseline.json                           │
│     ├── Diff the two snapshots                       │
│     │    ├── hash changed?  → MODIFIED               │
│     │    ├── file missing?  → DELETED                │
│     │    └── new file?      → NEW                    │
│     ├── Display results with colour coding           │
│     └── Append timestamped entry to fim_log.txt      │
└─────────────────────────────────────────────────────┘
```

SHA-256 produces a 256-bit fingerprint of every file's binary content. Even a single flipped bit results in a completely different hash — making it cryptographically robust for tamper detection.

---

## ✨ Features

| Feature | Detail |
|---|---|
| 🔐 SHA-256 hashing | Cryptographically strong file fingerprinting |
| 📂 Folder browser | GUI folder picker |
| ⚡ Baseline creation | One-click snapshot with JSON persistence |
| 🔍 Integrity scan | Compares live state vs saved baseline |
| 🟢🔴🟡 Colour-coded output | Green = OK, Red = modified/deleted, Yellow = new |
| 🕒 Timestamp logging | Every scan logged to `fim_log.txt` |
| 🚫 Hidden file filtering | Skips `.` and `~` temp/system files |
| 🖥️ Dark terminal GUI | Professional dark-theme Tkinter interface |

---

## 📋 Requirements

- Python 3.10 or higher
- Linux (tested on Ubuntu 22.04, Debian 12, Kali Linux)
- Standard library only — **no external packages required**

```
hashlib   ← built-in
tkinter   ← built-in (install below if missing)
json      ← built-in
os        ← built-in
datetime  ← built-in
```

---

## 🚀 Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/fim-tool.git
cd fim-tool

# 2. Ensure tkinter is available (Debian/Ubuntu/Kali)
sudo apt install python3-tk -y

# 3. Run the application
python3 fim.py
```

No virtual environment or pip install needed.

---

## 🖥️ How to Use

### Step 1 — Select a folder
Click **"📂 Select Folder"** and choose the directory you want to monitor (e.g., `/etc`, `/var/www/html`, or any project folder).

### Step 2 — Create a baseline
Click **"⚡ Create Baseline"**. The tool will:
- Walk the entire directory tree
- Hash every file with SHA-256
- Save `baseline.json` inside the monitored folder

### Step 3 — Scan & Compare
Make changes to the folder (edit a file, add one, delete one), then click **"🔍 Scan & Compare"**. Results appear instantly in the output terminal.

---

## 📸 Example Output

```
──────────────────────────────────────────────────────────────────────
[2024-11-15 14:32:01] 🔍 Starting integrity scan …
    Baseline files : 24
    Current files  : 25
──────────────────────────────────────────────────────────────────────
  ⚠  MODIFIED FILES (1):
     [MODIFIED]  config/settings.cfg

  ✖  DELETED FILES (1):
     [DELETED]   logs/access.log

  ➕  NEW FILES (1):
     [NEW]       uploads/malware.sh

──────────────────────────────────────────────────────────────────────
[2024-11-15 14:32:01] 🚨  ALERT — 3 change(s) detected!
    Log appended: /home/user/test_folder/fim_log.txt
```

---

## 📁 Project Structure

```
fim-tool/
├── fim.py            ← Main application (GUI + hashing logic)
├── README.md         ← This file
└── (runtime outputs)
    ├── baseline.json ← Generated on first baseline creation
    └── fim_log.txt   ← Appended on every scan
```

---

## 🔒 Cybersecurity Relevance

File Integrity Monitoring is a **Tier-1 Blue Team control** used in real SOC environments.

| Framework | FIM Requirement |
|---|---|
| **PCI-DSS** | Requirement 11.5 — deploy FIM on critical files |
| **HIPAA** | Audit controls for detecting ePHI tampering |
| **ISO 27001** | A.12.4 — logging and monitoring events |
| **NIST SP 800-53** | SI-7 — Software, Firmware, and Information Integrity |
| **CIS Controls** | Control 3 — Data Protection; Control 8 — Audit Log Management |

### Real-world use cases:
- **Ransomware detection** — bulk file modifications trigger alerts before encryption completes
- **Web shell detection** — new `.php` or `.sh` files in `/var/www/html` indicate webshell upload
- **Insider threat** — tracks unauthorized modification of sensitive configuration files
- **Compliance auditing** — provides evidence of file integrity for auditors

Commercial FIM tools include Tripwire, OSSEC/Wazuh, Qualys FIM, and Microsoft Defender for Endpoint. This project demonstrates the same core logic used by those tools.

---

## ⚠️ Disclaimer

> This tool is developed for **educational and portfolio purposes only**.  
> Use only on systems and files you own or have explicit written permission to monitor.  
> The author assumes no liability for misuse of this software.

---

## 📜 License

MIT License — free to use, modify, and distribute with attribution.

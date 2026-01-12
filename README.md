# SecureUSB Sentinel 🔐

SecureUSB Sentinel is a real-time USB security system for Linux that detects malicious USB behavior, traps malware using honeytokens, detects data exfiltration, and isolates the system by activating network quarantine.

## Features
- Automatic USB detection
- Secure sandboxing per USB device
- Honeytoken trap files
- Exfiltration rate detection
- Real network quarantine using iptables
- Live GUI dashboard (Tkinter)
- Whitelist trusted USB devices
- Demo mode for simulation

## Tech Stack
- Bash
- Python (Tkinter)
- inotify
- iptables
- Linux (Ubuntu)

## How to Run
```bash
sudo python3 secureusb_dashboard.py

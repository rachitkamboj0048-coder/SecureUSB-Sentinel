#!/usr/bin/env python3
"""
SecureUSB Sentinel — Final Dashboard (Dark, Upgraded)
Complete single-file dashboard with whitelist, demo, chart, alerts, and robust refresh behaviour.
"""
import os, glob, subprocess, threading, time
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

# ---------- CONFIG ----------
LOG_DIR = "/var/log/secureusb"
SANDBOX_DIR = "/var/lib/secureusb/sandbox"
QUAR_STATE_PATTERN = "/var/run/secureusb_netquar_*.state"
WHITELIST_PATH = "/etc/secureusb/whitelist.conf"
SIM_SCRIPT = "/home/rachit/Desktop/secureusb_simulate_demo.sh"
PROJECT_BRIEF_CANDIDATES = [
    "/home/rachit/Desktop/S24CSEU0299_Project_Details.docx",
    "/home/rachit/Desktop/SecureUSB_Sentinel_Project_Brief.docx",
    "/mnt/data/S24CSEU0299_Project_Details.docx",
    "/mnt/data/SecureUSB_Sentinel_Project_Brief.docx"
]
# Theme
BG = "#0f1115"
CARD_BG = "#0f1720"
CARD_ALT = "#0b0d10"
FG = "#dbe9ff"
ACCENT = "#22c55e"
ALERT = "#ef4444"
WARN = "#f59e0b"
# --------------------------------

def ensure_whitelist():
    d = os.path.dirname(WHITELIST_PATH)
    try:
        os.makedirs(d, exist_ok=True)
    except:
        pass
    if not os.path.exists(WHITELIST_PATH):
        try:
            with open(WHITELIST_PATH, "w") as f:
                f.write("")
        except:
            pass

def read_whitelist():
    ensure_whitelist()
    try:
        with open(WHITELIST_PATH, "r") as f:
            return [l.strip() for l in f.readlines() if l.strip()]
    except:
        return []

def add_to_whitelist(serial):
    try:
        wl = read_whitelist()
        if serial in wl:
            return False
        wl.append(serial)
        with open(WHITELIST_PATH, "w") as f:
            f.write("\n".join(wl) + "\n")
        return True
    except:
        return False

def remove_from_whitelist(serial):
    try:
        wl = read_whitelist()
        if serial not in wl:
            return False
        wl = [x for x in wl if x != serial]
        with open(WHITELIST_PATH, "w") as f:
            f.write("\n".join(wl) + "\n")
        return True
    except:
        return False

def tail_file(path, lines=200):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            size = 4096
            data = b''
            nlcount = 0
            while end > 0 and nlcount < lines:
                to_read = min(size, end)
                f.seek(end - to_read)
                chunk = f.read(to_read)
                data = chunk + data
                end -= to_read
                nlcount = data.count(b'\n')
            text = data.decode(errors='replace').splitlines()[-lines:]
            return text
    except Exception as e:
        return [f"(error reading {path}: {e})"]

def get_latest_logs():
    logs = {}
    targets = {
        "handler": os.path.join(LOG_DIR, "handler.log"),
        "honey": os.path.join(LOG_DIR, "honey.log"),
        "exfil": None,
        "network": os.path.join(LOG_DIR, "network_quarantine.log"),
        "scan": os.path.join(LOG_DIR, "scan.log"),
        "sandbox": os.path.join(LOG_DIR, "sandbox.log"),
    }
    exfil_files = sorted(glob.glob(os.path.join(LOG_DIR, "exfil_*.log")), key=lambda p: os.path.getmtime(p)) if os.path.isdir(LOG_DIR) else []
    targets["exfil"] = exfil_files[-1] if exfil_files else os.path.join(LOG_DIR, "exfil_latest.log")
    for k,p in targets.items():
        if p and os.path.exists(p):
            logs[k] = tail_file(p, lines=200)
        else:
            logs[k] = [f"(no {k} log found at {p})"]
    return logs

def list_sandboxes():
    try:
        items = sorted(os.listdir(SANDBOX_DIR), key=lambda x: os.path.getmtime(os.path.join(SANDBOX_DIR, x)))
        return items
    except:
        return []

def quarantine_states():
    files = glob.glob(QUAR_STATE_PATTERN)
    states = {}
    for f in files:
        name = os.path.basename(f)
        try:
            with open(f, "r") as fh:
                states[name] = fh.read().strip()
        except:
            states[name] = ""
    return states

def release_quarantine(sid):
    script = "/usr/local/bin/secureusb_network_quarantine.sh"
    if not os.path.exists(script):
        messagebox.showerror("Missing", f"{script} not found")
        return
    try:
        subprocess.check_call(["sudo", script, "release", sid])
        messagebox.showinfo("Released", f"Quarantine released for {sid}")
    except subprocess.CalledProcessError as e:
        messagebox.showerror("Error", f"Failed to release quarantine: {e}")
    except Exception as e:
        messagebox.showerror("Error", f"Failed to release quarantine: {e}")

def get_usb_metadata_for_sid(sid):
    meta = {"sid": sid, "vendor": "unknown", "product": "unknown", "serial": sid, "mount": "(unknown)", "first_seen": "(unknown)", "trust": "Untrusted"}
    # attempt handler log parse for first seen timestamp
    try:
        hl = os.path.join(LOG_DIR, "handler.log")
        if os.path.exists(hl):
            for line in reversed(tail_file(hl, lines=1000)):
                if sid in line:
                    meta["first_seen"] = line.split()[0]
                    break
    except:
        pass
    merged = os.path.join(SANDBOX_DIR, sid, "merged")
    if os.path.exists(merged):
        meta["mount"] = merged
    wl = read_whitelist()
    if meta.get("serial") in wl:
        meta["trust"] = "Trusted"
    return meta

# ------------ DASHBOARD APP ------------
class DarkFrame(ttk.Frame):
    def __init__(self, master, **kw):
        super().__init__(master, **kw)
        self.configure(style="Card.TFrame")

class DashboardApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SecureUSB Sentinel — Final Dashboard")
        self.geometry("1400x820")
        self.configure(bg=BG)
        self._stop = False

        # state for preserving selections & views
        self._sbx_selection = None
        self._quar_selection = None
        self._sbx_yview = 0.0
        self._quar_yview = 0.0
        self._log_views = {}
        self.exfil_rates = []

        self._setup_style()
        self.create_widgets()
        ensure_whitelist()
        self.update_loop()

    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use('clam')
        except:
            pass
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD_BG, relief="flat")
        style.configure("CardAlt.TFrame", background=CARD_ALT)
        style.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=BG, foreground=FG, font=("Segoe UI", 12, "bold"))
        style.configure("Alert.TLabel", background=ALERT, foreground="#fff")
        style.configure("Warn.TLabel", background=WARN, foreground="#111")
        style.configure("TButton", background=CARD_BG, foreground=FG)

    def create_widgets(self):
        # top summary
        top = ttk.Frame(self); top.pack(fill=tk.X, padx=12, pady=10)
        left_cards = ttk.Frame(top); left_cards.pack(side=tk.LEFT)
        self.card_quar = DarkFrame(left_cards); self.card_quar.pack(side=tk.LEFT, padx=6)
        self.quar_label = ttk.Label(self.card_quar, text="NONE", style="Title.TLabel"); self.quar_label.pack(padx=12, pady=10)
        self.card_sbx = DarkFrame(left_cards); self.card_sbx.pack(side=tk.LEFT, padx=6)
        self.sbx_label = ttk.Label(self.card_sbx, text="0", style="Title.TLabel"); self.sbx_label.pack(padx=12, pady=10)
        self.card_honey = DarkFrame(left_cards); self.card_honey.pack(side=tk.LEFT, padx=6)
        self.honey_label = ttk.Label(self.card_honey, text="None", style="Title.TLabel"); self.honey_label.pack(padx=12, pady=10)

        # demo/status
        right_top = ttk.Frame(top); right_top.pack(side=tk.RIGHT)
        ttk.Button(right_top, text="Demo Mode", command=self.run_demo).pack(side=tk.RIGHT, padx=6)
        self.status_label = ttk.Label(right_top, text="Status: Idle"); self.status_label.pack(side=tk.RIGHT, padx=6)

        # controls row
        ctrl = ttk.Frame(self); ctrl.pack(fill=tk.X, padx=12, pady=6)
        ttk.Button(ctrl, text="Refresh", command=self.manual_refresh).pack(side=tk.LEFT, padx=6)
        ttk.Button(ctrl, text="Release Selected Quarantine", command=self.on_release).pack(side=tk.LEFT, padx=6)
        ttk.Button(ctrl, text="Open Project Brief", command=self.open_brief).pack(side=tk.LEFT, padx=6)
        self.pause_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(ctrl, text="Pause refresh", variable=self.pause_var).pack(side=tk.LEFT, padx=8)

        # main panes: left lists, center logs, right meta+chart
        main = ttk.Panedwindow(self, orient=tk.HORIZONTAL); main.pack(fill=tk.BOTH, expand=True, padx=12, pady=8)
        leftp = ttk.Frame(main, width=320); main.add(leftp, weight=1)
        centerp = ttk.Frame(main); main.add(centerp, weight=3)
        rightp = ttk.Frame(main, width=380); main.add(rightp, weight=1)

        # left lists
        ttk.Label(leftp, text="Sandboxes").pack(anchor="w")
        self.sbx_list = tk.Listbox(leftp, height=18, exportselection=False, bg=CARD_BG, fg=FG, selectbackground="#223344", selectforeground=FG)
        self.sbx_list.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        self.sbx_list.bind("<<ListboxSelect>>", self.on_sbx_select)
        ttk.Label(leftp, text="Quarantine States").pack(anchor="w")
        self.quar_list = tk.Listbox(leftp, height=8, exportselection=False, bg=CARD_BG, fg=FG, selectbackground="#223344", selectforeground=FG)
        self.quar_list.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        self.quar_list.bind("<<ListboxSelect>>", self.on_quar_select)

        # center logs notebook
        self.nb = ttk.Notebook(centerp); self.nb.pack(fill=tk.BOTH, expand=True)
        self.log_texts = {}
        for tab in ["handler","honey","exfil","network","sandbox","scan"]:
            f = ttk.Frame(self.nb); self.nb.add(f, text=tab.upper())
            tf = ttk.Frame(f); tf.pack(fill=tk.BOTH, expand=True)
            txt = tk.Text(tf, wrap="none", bg="#071018", fg=FG, insertbackground=FG)
            txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            ysb = ttk.Scrollbar(tf, orient="vertical", command=txt.yview); ysb.pack(side=tk.RIGHT, fill=tk.Y)
            txt.configure(yscrollcommand=ysb.set)
            xsb = ttk.Scrollbar(f, orient="horizontal"); xsb.pack(fill=tk.X); txt.configure(xscrollcommand=xsb.set); xsb.config(command=txt.xview)
            self.log_texts[tab] = txt
            self._log_views[tab] = (0.0, 0.0)

        # right panel: metadata + whitelist + chart
        meta_card = DarkFrame(rightp); meta_card.pack(fill=tk.X, padx=6, pady=6)
        ttk.Label(meta_card, text="USB Device", style="Title.TLabel").pack(anchor="w", padx=8, pady=(8,0))
        self.meta_text = tk.Text(meta_card, height=8, bg=CARD_BG, fg=FG, bd=0)
        self.meta_text.pack(fill=tk.X, padx=8, pady=6)
        wl_card = DarkFrame(rightp); wl_card.pack(fill=tk.X, padx=6, pady=6)
        ttk.Label(wl_card, text="Whitelist", style="Title.TLabel").pack(anchor="w", padx=8, pady=(8,0))
        self.wl_list = tk.Listbox(wl_card, height=5, bg=CARD_BG, fg=FG)
        self.wl_list.pack(fill=tk.X, padx=8, pady=6)
        btnf = ttk.Frame(wl_card); btnf.pack(fill=tk.X, padx=8, pady=(0,8))
        ttk.Button(btnf, text="Add Selected USB", command=self.add_selected_to_whitelist).pack(side=tk.LEFT, padx=4)
        ttk.Button(btnf, text="Remove Selected", command=self.remove_selected_from_whitelist).pack(side=tk.LEFT, padx=4)
        ttk.Button(btnf, text="Reload WL", command=self.load_whitelist).pack(side=tk.LEFT, padx=4)

        chart_card = DarkFrame(rightp); chart_card.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        ttk.Label(chart_card, text="Exfil Rate (events/sec)", style="Title.TLabel").pack(anchor="w", padx=8, pady=(8,0))
        self.canvas = tk.Canvas(chart_card, height=140, bg="#071018", bd=0, highlightthickness=0)
        self.canvas.pack(fill=tk.X, padx=8, pady=8)

        # alert banner & footer
        self.alert_banner = ttk.Label(self, text="", style="Alert.TLabel")
        self.alert_banner.pack(fill=tk.X, padx=12, pady=(0,6))
        self.alert_visible = False
        self.bottom = ttk.Frame(self); self.bottom.pack(fill=tk.X, padx=12, pady=(0,8))
        self.dev_info = ttk.Label(self.bottom, text="USB: none", style="TLabel"); self.dev_info.pack(side=tk.LEFT)

        # initial load
        self.load_whitelist_into_widget()

    # -------------- Refresh & preservation --------------
    def manual_refresh(self):
        self._capture_selection_and_views()
        self._do_refresh()
        self._restore_selection_and_views()

    def refresh(self):
        self._capture_selection_and_views()
        self._do_refresh()
        self._restore_selection_and_views()

    def _capture_selection_and_views(self):
        try:
            s = self.sbx_list.curselection(); self._sbx_selection = self.sbx_list.get(s[0]) if s else None
        except: self._sbx_selection = None
        try: self._sbx_yview = self.sbx_list.yview()[0]
        except: self._sbx_yview = 0.0
        try:
            q = self.quar_list.curselection(); self._quar_selection = self.quar_list.get(q[0]) if q else None
        except: self._quar_selection = None
        try: self._quar_yview = self.quar_list.yview()[0]
        except: self._quar_yview = 0.0
        for tab, txt in self.log_texts.items():
            try:
                y = txt.yview(); x = txt.xview(); self._log_views[tab] = (y[0], x[0])
            except:
                self._log_views[tab] = (0.0, 0.0)

    def _do_refresh(self):
        logs = get_latest_logs()
        for k, lines in logs.items():
            txt = "\n".join(lines[-200:])
            widget = self.log_texts.get(k)
            if widget:
                widget.config(state="normal"); widget.delete("1.0", tk.END); widget.insert("1.0", txt); widget.config(state="normal")

        sbx = list_sandboxes(); self.sbx_list.delete(0, tk.END)
        for s in sbx: self.sbx_list.insert(tk.END, s)

        states = quarantine_states(); self.quar_list.delete(0, tk.END); q_items = []
        for k, v in states.items():
            item = f"{k} : {v}"; q_items.append(item); self.quar_list.insert(tk.END, item)

        # top cards
        self.sbx_label.config(text=str(len(sbx))); self.quar_label.config(text="ACTIVE" if states else "NONE")

        honey_lines = logs.get("honey", []); honey_event = "None"
        for ln in reversed(honey_lines):
            if "HONEY" in ln.upper():
                honey_event = ln; break
        self.honey_label.config(text=honey_event)
        self.status_label.config(text=f"Last update: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        # metadata panel (only based on preserved selection)
        if self._sbx_selection:
            md = get_usb_metadata_for_sid(self._sbx_selection)
            text_lines = [f"{k}: {v}" for k, v in md.items()]
            self.meta_text.config(state="normal"); self.meta_text.delete("1.0", tk.END); self.meta_text.insert("1.0", "\n".join(text_lines)); self.meta_text.config(state="disabled")
            self.dev_info.config(text=f"USB: {self._sbx_selection}")
        else:
            self.meta_text.config(state="normal"); self.meta_text.delete("1.0", tk.END); self.meta_text.insert("1.0", "(select a sandbox to view metadata)"); self.meta_text.config(state="disabled"); self.dev_info.config(text="USB: none")

        # compute exfil rate for the selected SID
        exfil_log = os.path.join(LOG_DIR, f"exfil_{self._sbx_selection}.log") if self._sbx_selection else None
        rate = 0.0
        if exfil_log and os.path.exists(exfil_log):
            lines = tail_file(exfil_log, lines=500)
            now = int(time.time())
            count = 0
            for ln in reversed(lines):
                try:
                    ts = int(ln.split()[0])
                    if ts >= now - 5:
                        count += 1
                    else:
                        break
                except:
                    pass
            rate = count / 5.0
        self.exfil_rates.append(rate)
        if len(self.exfil_rates) > 30: self.exfil_rates.pop(0)
        self._draw_chart(self.exfil_rates)

        # show/hide alert banner depending on quarantine states
        if quarantine_states():
            self._show_alert("QUARANTINE ACTIVE — NETWORK QUARANTINED")
        else:
            self._hide_alert()

    def _restore_selection_and_views(self):
        try:
            if self._sbx_selection:
                all_sbx = list_sandboxes()
                try:
                    idx = all_sbx.index(self._sbx_selection)
                    self.sbx_list.selection_set(idx); self.sbx_list.see(idx)
                except ValueError:
                    pass
            try: self.sbx_list.yview_moveto(self._sbx_yview)
            except: pass
        except: pass

        try:
            if self._quar_selection:
                q_items = [self.quar_list.get(i) for i in range(self.quar_list.size())]
                try:
                    qidx = q_items.index(self._quar_selection); self.quar_list.selection_set(qidx); self.quar_list.see(qidx)
                except ValueError:
                    pass
            try: self.quar_list.yview_moveto(self._quar_yview)
            except: pass
        except: pass

        for tab, txt in self.log_texts.items():
            try:
                yfrac, xfrac = self._log_views.get(tab, (0.0, 0.0))
                txt.yview_moveto(yfrac); txt.xview_moveto(xfrac)
            except:
                pass

    # -------------- chart & alerts --------------
    def _draw_chart(self, data):
        self.canvas.delete("all")
        w = self.canvas.winfo_width() or 300
        h = self.canvas.winfo_height() or 140
        if not data:
            return
        maxv = max(max(data), 1.0)
        margin = 6
        barw = max(6, int((w - 2*margin) / len(data)))
        for i, v in enumerate(data):
            x0 = margin + i * barw
            x1 = x0 + barw - 2
            y1 = h - margin
            y0 = margin + (1.0 - (v / maxv)) * (h - 2*margin)
            color = ACCENT if v < 5 else WARN if v < 15 else ALERT
            self.canvas.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
        self.canvas.create_text(8, 8, anchor="nw", text=f"latest rate: {data[-1]:.2f}/s", fill=FG, font=("Segoe UI", 9))

    def _show_alert(self, text):
        if not self.alert_visible:
            self.alert_visible = True
            self.alert_banner.config(text=text)
            self._blink_alert()
        else:
            self.alert_banner.config(text=text)

    def _blink_alert(self):
        if not getattr(self, "alert_visible", False):
            self.alert_banner.config(text=""); return
        bg = ALERT if int(time.time() * 2) % 2 == 0 else "#b43333"
        try:
            self.alert_banner.config(background=bg)
        except:
            pass
        self.after(600, self._blink_alert)

    def _hide_alert(self):
        if getattr(self, "alert_visible", False):
            self.alert_visible = False
            try:
                self.alert_banner.config(text=""); self.alert_banner.config(background=BG)
            except:
                pass

    # -------------- handlers --------------
    def on_sbx_select(self, event):
        sel = self.sbx_list.curselection()
        if not sel:
            return
        name = self.sbx_list.get(sel[0])
        merged = os.path.join(SANDBOX_DIR, name, "merged")
        try:
            entries = sorted(os.listdir(merged))
            if not entries:
                entries_text = "(merged empty)"
            else:
                parts = []
                for e in entries[:200]:
                    p = os.path.join(merged, e)
                    try:
                        if os.path.isfile(p):
                            size = os.path.getsize(p)
                            if size > 200*1024:
                                parts.append(f"{e} — {size} bytes (large, preview skipped)")
                            else:
                                with open(p, "r", errors="replace") as fh:
                                    lines = fh.readlines()[:200]
                                preview = "".join(lines).strip()
                                parts.append(f"--- {e} ({size} bytes) ---\n{preview}")
                        else:
                            parts.append(f"{e} — (directory)")
                    except Exception as read_e:
                        parts.append(f"{e} — (error reading: {read_e})")
                entries_text = "\n\n".join(parts)
        except Exception as e:
            entries_text = f"(error listing merged: {e})"
        if len(entries_text) > 20000:
            entries_text = entries_text[:20000] + "\n\n...[truncated]"
        messagebox.showinfo("Merged contents", f"Sandbox: {name}\n\n{entries_text}")

    def on_quar_select(self, event):
        # nothing needed here; selection is preserved
        pass

    # whitelist UI
    def load_whitelist(self):
        # manual reload action (do not auto-call frequently)
        try:
            ensure_whitelist()
            wl = read_whitelist()
            self.wl_list.delete(0, tk.END)
            for s in wl:
                self.wl_list.insert(tk.END, s)
            messagebox.showinfo("Whitelist", "Whitelist reloaded")
        except Exception as e:
            messagebox.showerror("Whitelist", f"Failed to reload: {e}")

    def load_whitelist_into_widget(self):
        # light update without popup (used during refresh but less aggressive)
        try:
            wl = read_whitelist()
            # only update if different to avoid losing selection
            cur = [self.wl_list.get(i) for i in range(self.wl_list.size())] if self.wl_list.size() else []
            if cur != wl:
                self.wl_list.delete(0, tk.END)
                for s in wl: self.wl_list.insert(tk.END, s)
        except:
            pass

    def add_selected_to_whitelist(self):
        sel = self.sbx_list.curselection()
        if not sel:
            messagebox.showwarning("Select", "Select a sandbox/USB first")
            return
        sid = self.sbx_list.get(sel[0])
        md = get_usb_metadata_for_sid(sid)
        serial = md.get("serial") or sid
        if add_to_whitelist(serial):
            messagebox.showinfo("Whitelist", f"Added {serial}")
            self.load_whitelist_into_widget()
        else:
            messagebox.showerror("Whitelist", "Failed to add (permission?)")

    def remove_selected_from_whitelist(self):
        sel = self.wl_list.curselection()
        if not sel:
            messagebox.showwarning("Select", "Select whitelist entry first")
            return
        serial = self.wl_list.get(sel[0])
        if remove_from_whitelist(serial):
            messagebox.showinfo("Whitelist", f"Removed {serial}")
            self.load_whitelist_into_widget()
        else:
            messagebox.showerror("Whitelist", "Failed to remove (permission?)")

    # release logic
    def on_release(self):
        sel = self.quar_list.curselection()
        if not sel:
            messagebox.showwarning("Select", "Select an active quarantine first")
            return
        entry = self.quar_list.get(sel[0])
        state_file = entry.split(":")[0].strip()
        sid = state_file.replace("secureusb_netquar_", "").replace(".state", "")
        if not sid:
            messagebox.showerror("Error", "Could not parse SID from selection")
            return
        if messagebox.askyesno("Confirm", f"Release quarantine for SID={sid}?"):
            threading.Thread(target=release_quarantine, args=(sid,), daemon=True).start()

    def open_brief(self):
        for p in PROJECT_BRIEF_CANDIDATES:
            if os.path.exists(p):
                try:
                    subprocess.Popen(["xdg-open", p])
                    return
                except:
                    messagebox.showinfo("Project brief", f"Project brief path: {p}")
                    return
        messagebox.showinfo("Project brief", "Brief not found in default locations. Place it on Desktop as S24CSEU0299_Project_Details.docx")

    # Demo mode (clean start & cleanup so it can be re-run)
    def run_demo(self):
        def demo_flow():
            # kill previous simulate script if any
            try:
                subprocess.call(["sudo", "pkill", "-f", "secureusb_simulate_demo.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except:
                pass
            self.status_label.config(text="Demo: starting simulation...")
            self.manual_refresh()
            # start simulate script
            try:
                subprocess.Popen(["sudo", SIM_SCRIPT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except:
                pass
            # show demo banner while it runs
            self._show_alert("DEMO RUNNING — Simulating attack")
            # NOTE: automatic release disabled — wait for manual action in GUI
            self.status_label.config(text="Demo running — awaiting manual release")
            # stop the simulator process to stop further simulated events, but DO NOT release quarantines
            try:
                subprocess.call(["sudo", "pkill", "-f", "secureusb_simulate_demo.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except:
                pass
            self.manual_refresh()
            self.status_label.config(text="Status: Idle")
        threading.Thread(target=demo_flow, daemon=True).start()

    def on_close(self):
        self._stop = True
        self.destroy()

    # periodic loop (respects pause; does not reload whitelist every second)
    def update_loop(self):
        if not self._stop:
            paused = False
            try:
                paused = bool(self.pause_var.get())
            except:
                paused = False
            if not paused:
                self.refresh()
            # whitelist is manual; do not refresh it here to avoid selection loss
            self.after(1000, self.update_loop)

# ---------- main ----------
if __name__ == "__main__":
    ensure_whitelist()
    app = DashboardApp()
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()


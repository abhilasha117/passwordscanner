import tkinter as tk
from tkinter import ttk, messagebox
import re
from scapy.all import ARP, Ether, srp

# ---------------- PASSWORD CHECKER ----------------
def check_password_strength(event=None):
    password = entry_password.get()
    strength = 0

    # Check conditions
    if len(password) >= 8:
        strength += 1
    if re.search(r"[A-Z]", password) and re.search(r"[a-z]", password):
        strength += 1
    if re.search(r"[0-9]", password):
        strength += 1
    if re.search(r"[@$!%*?&]", password):
        strength += 1

    # Update progress bar + label
    if strength == 0:
        strength_label.config(text="Very Weak", foreground="red")
        strength_bar['value'] = 0
        strength_bar.configure(style="Red.Horizontal.TProgressbar")
    elif strength == 1:
        strength_label.config(text="Weak", foreground="red")
        strength_bar['value'] = 25
        strength_bar.configure(style="Red.Horizontal.TProgressbar")
    elif strength == 2:
        strength_label.config(text="Medium", foreground="orange")
        strength_bar['value'] = 50
        strength_bar.configure(style="Orange.Horizontal.TProgressbar")
    elif strength == 3:
        strength_label.config(text="Strong", foreground="blue")
        strength_bar['value'] = 75
        strength_bar.configure(style="Blue.Horizontal.TProgressbar")
    elif strength == 4:
        strength_label.config(text="Very Strong", foreground="green")
        strength_bar['value'] = 100
        strength_bar.configure(style="Green.Horizontal.TProgressbar")

# ---------------- NETWORK SCANNER ----------------
def network_scan():
    ip_range = entry_ip.get()
    if not ip_range:
        messagebox.showwarning("Input Error", "Please enter an IP range!")
        return

    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp

    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []
    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})

    # Clear previous results
    text_output.delete(1.0, tk.END)

    if devices:
        text_output.insert(tk.END, "Available devices in the network:\n")
        text_output.insert(tk.END, "IP Address\t\tMAC Address\n")
        text_output.insert(tk.END, "-"*40 + "\n")
        for device in devices:
            text_output.insert(tk.END, f"{device['ip']}\t{device['mac']}\n")
    else:
        text_output.insert(tk.END, "No devices found!\n")

# ---------------- MAIN GUI ----------------
root = tk.Tk()
root.title("Cybersecurity Mini Toolkit")
root.geometry("520x420")

# Notebook (Tabs)
notebook = ttk.Notebook(root)
notebook.pack(expand=True, fill="both")

# ---- Password Tab ----
frame_password = ttk.Frame(notebook)
notebook.add(frame_password, text="Password Checker")

ttk.Label(frame_password, text="Enter Password:").pack(pady=10)
entry_password = ttk.Entry(frame_password, show="*", width=30)
entry_password.pack(pady=5)
entry_password.bind("<KeyRelease>", check_password_strength)

strength_label = ttk.Label(frame_password, text="Type a password...")
strength_label.pack(pady=5)

# Progressbar styles
style = ttk.Style()
style.configure("Red.Horizontal.TProgressbar", troughcolor='white', background='red')
style.configure("Orange.Horizontal.TProgressbar", troughcolor='white', background='orange')
style.configure("Blue.Horizontal.TProgressbar", troughcolor='white', background='blue')
style.configure("Green.Horizontal.TProgressbar", troughcolor='white', background='green')

strength_bar = ttk.Progressbar(frame_password, length=250, mode='determinate')
strength_bar.pack(pady=10)

# ---- Network Tab ----
frame_network = ttk.Frame(notebook)
notebook.add(frame_network, text="Network Scanner")

ttk.Label(frame_network, text="Enter IP Range (e.g., 192.168.1.1/24):").pack(pady=10)
entry_ip = ttk.Entry(frame_network, width=30)
entry_ip.pack(pady=5)

ttk.Button(frame_network, text="Scan Network", command=network_scan).pack(pady=10)

text_output = tk.Text(frame_network, height=10, width=55)
text_output.pack(pady=10)

root.mainloop()

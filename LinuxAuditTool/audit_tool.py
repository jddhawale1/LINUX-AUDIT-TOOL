import tkinter as tk
import subprocess
import os
import platform
from datetime import datetime

# -----------------------------
# Global Variables
# -----------------------------

score = 0
total_checks = 0
results = []

# -----------------------------
# Utility Functions
# -----------------------------

def run_command(cmd):
    try:
        return subprocess.getoutput(cmd)
    except:
        return "error"


def add_result(name, status, recommendation="", points=10):
    global score, total_checks

    total_checks += 1

    if status == "PASS":
        score += points

    results.append({
        "check": name,
        "status": status,
        "recommendation": recommendation
    })


# -----------------------------
# System Information
# -----------------------------

def check_system_info():

    info = {
        "OS": platform.system(),
        "Kernel": platform.release(),
        "Hostname": platform.node(),
        "Time": str(datetime.now())
    }

    return info


# -----------------------------
# Firewall Check
# -----------------------------

def check_firewall():

    output = run_command("ufw status")

    if "active" in output.lower():
        add_result("Firewall Enabled", "PASS")
    else:
        add_result(
            "Firewall Enabled",
            "FAIL",
            "Enable firewall using: sudo ufw enable"
        )


# -----------------------------
# SSH Hardening Check
# -----------------------------

def check_ssh():

    try:

        with open("/etc/ssh/sshd_config") as f:
            data = f.read()

        if "PermitRootLogin no" in data:
            add_result("SSH Root Login Disabled", "PASS")
        else:
            add_result(
                "SSH Root Login Disabled",
                "FAIL",
                "Set PermitRootLogin no in sshd_config"
            )

        if "PasswordAuthentication no" in data:
            add_result("SSH Password Auth Disabled", "PASS")
        else:
            add_result(
                "SSH Password Auth Disabled",
                "FAIL",
                "Disable password authentication"
            )

    except:

        add_result(
            "SSH Configuration Check",
            "WARNING",
            "Could not read sshd_config"
        )


# -----------------------------
# File Permission Check
# -----------------------------

def check_permissions():

    critical_files = {
        "/etc/passwd": "644",
        "/etc/shadow": "640"
    }

    for file, expected in critical_files.items():

        try:

            perm = oct(os.stat(file).st_mode)[-3:]

            if perm == expected:
                add_result(f"{file} Permission", "PASS")
            else:
                add_result(
                    f"{file} Permission",
                    "FAIL",
                    f"Run chmod {expected} {file}"
                )

        except:

            add_result(
                f"{file} Permission",
                "WARNING",
                "File not accessible"
            )


# -----------------------------
# Service Audit
# -----------------------------

def check_services():

    risky = ["telnet", "ftp", "rsh"]

    services = run_command(
        "systemctl list-unit-files --state=enabled"
    )

    found = False

    for r in risky:

        if r in services:
            add_result(
                f"Risky Service {r}",
                "FAIL",
                f"Disable service {r}"
            )
            found = True

    if not found:
        add_result("Risky Services", "PASS")


# -----------------------------
# Rootkit Scan
# -----------------------------

def check_rootkits():

    rkhunter = run_command("which rkhunter")

    if rkhunter != "":
        add_result("Rootkit Scanner Installed", "PASS")
    else:
        add_result(
            "Rootkit Scanner Installed",
            "FAIL",
            "Install rkhunter"
        )


# -----------------------------
# DPDP Compliance Checks
# -----------------------------

def check_dpdp():

    # Logging check
    logs = run_command("systemctl is-active rsyslog")

    if "active" in logs:
        add_result("System Logging Enabled", "PASS")
    else:
        add_result(
            "System Logging Enabled",
            "FAIL",
            "Enable rsyslog logging"
        )

    # Encryption tools
    gpg = run_command("which gpg")

    if gpg != "":
        add_result("Encryption Tools Installed", "PASS")
    else:
        add_result(
            "Encryption Tools Installed",
            "FAIL",
            "Install GnuPG"
        )

    # Access control
    if os.path.exists("/etc/sudoers"):
        add_result("Access Control Configured", "PASS")
    else:
        add_result(
            "Access Control Configured",
            "FAIL",
            "Check sudo access control"
        )


# -----------------------------
# Report Generator
# -----------------------------

def generate_report(system_info):

    os.makedirs("reports", exist_ok=True)

    txt_file = "reports/audit_report.txt"
    html_file = "reports/audit_report.html"

    status = "Secure" if score > 80 else "Moderate" if score > 50 else "Vulnerable"

    # TXT REPORT

    with open(txt_file, "w") as f:

        f.write("Linux Security Audit Report\n\n")

        for k, v in system_info.items():
            f.write(f"{k}: {v}\n")

        f.write("\nChecks:\n")

        for r in results:
            f.write(f"{r['check']} : {r['status']}\n")

        f.write(f"\nSecurity Score: {score}\n")
        f.write(f"System Status: {status}\n")

    # HTML REPORT

    with open(html_file, "w") as f:

        f.write("<html><body>")
        f.write("<h1>Linux Security Audit Report</h1>")

        for k, v in system_info.items():
            f.write(f"<p><b>{k}</b>: {v}</p>")

        f.write("<h2>Checks</h2><ul>")

        for r in results:
            color = "green" if r["status"] == "PASS" else "red"
            f.write(
                f"<li><span style='color:{color}'>{r['check']} : {r['status']}</span></li>"
            )

        f.write("</ul>")
        f.write(f"<h2>Security Score: {score}</h2>")
        f.write(f"<h2>Status: {status}</h2>")
        f.write("</body></html>")

    return txt_file, html_file


# -----------------------------
# Main Audit Logic
# -----------------------------

def run_audit():

    global score, total_checks, results

    score = 0
    total_checks = 0
    results = []

    output.delete("1.0", tk.END)

    sysinfo = check_system_info()

    check_firewall()
    check_ssh()
    check_permissions()
    check_services()
    check_rootkits()
    check_dpdp()

    txt, html = generate_report(sysinfo)

    output.insert(tk.END, "Audit Completed\n\n")

    for r in results:
        output.insert(tk.END, f"{r['check']} : {r['status']}\n")

    output.insert(tk.END, f"\nSecurity Score: {score}/100\n")
    output.insert(tk.END, f"Reports saved in /reports folder\n")


# -----------------------------
# GUI
# -----------------------------

root = tk.Tk()
root.title("Linux Hardening Audit Tool")
root.geometry("750x500")

title = tk.Label(
    root,
    text="Linux Security Hardening Audit Tool",
    font=("Arial", 16)
)

title.pack(pady=10)

scan_button = tk.Button(
    root,
    text="Run Security Audit",
    command=run_audit,
    font=("Arial", 12)
)

scan_button.pack(pady=10)

output = tk.Text(root, height=25, width=90)
output.pack()

root.mainloop()



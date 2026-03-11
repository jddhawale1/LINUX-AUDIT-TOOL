import tkinter as tk
import subprocess
import os
import platform
from datetime import datetime

score = 0
results = []

# ---------------------------
# Utility
# ---------------------------

def run_command(cmd):
    try:
        return subprocess.getoutput(cmd)
    except:
        return ""

def add_result(name,status,recommendation="",points=10):
    global score

    if status == "PASS":
        score += points

    results.append({
        "check":name,
        "status":status,
        "recommendation":recommendation
    })

# ---------------------------
# System Info
# ---------------------------

def system_info():

    return {
        "OS":platform.system(),
        "Kernel":platform.release(),
        "Hostname":platform.node(),
        "Time":str(datetime.now())
    }

# ---------------------------
# Firewall
# ---------------------------

def check_firewall():

    fw = run_command("ufw status")

    if "active" in fw.lower():
        add_result("Firewall Enabled","PASS")
    else:
        add_result(
            "Firewall Enabled",
            "FAIL",
            "Run sudo ufw enable"
        )

# ---------------------------
# SSH Hardening
# ---------------------------

def check_ssh():

    try:

        with open("/etc/ssh/sshd_config") as f:
            data = f.read()

        if "PermitRootLogin no" in data:
            add_result("SSH Root Login Disabled","PASS")
        else:
            add_result(
                "SSH Root Login Disabled",
                "FAIL",
                "Set PermitRootLogin no"
            )

        if "PasswordAuthentication no" in data:
            add_result("SSH Password Authentication Disabled","PASS")
        else:
            add_result(
                "SSH Password Authentication Disabled",
                "FAIL",
                "Disable password authentication"
            )

    except:

        add_result(
            "SSH Config",
            "WARNING",
            "Cannot read sshd_config"
        )

# ---------------------------
# File Permissions
# ---------------------------

def check_permissions():

    files={
        "/etc/passwd":"644",
        "/etc/shadow":"640"
    }

    for file,expected in files.items():

        try:

            perm=oct(os.stat(file).st_mode)[-3:]

            if perm==expected:
                add_result(f"{file} Permissions","PASS")

            else:
                add_result(
                    f"{file} Permissions",
                    "FAIL",
                    f"Run chmod {expected} {file}"
                )

        except:

            add_result(
                f"{file} Permissions",
                "WARNING",
                "File inaccessible"
            )

# ---------------------------
# Service Scan
# ---------------------------

def check_services():

    risky=["telnet","ftp","rsh"]

    services=run_command("systemctl list-unit-files --state=enabled")

    found=False

    for r in risky:

        if r in services:

            add_result(
                f"Risky Service {r}",
                "FAIL",
                f"Disable service {r}"
            )

            found=True

    if not found:
        add_result("Risky Services","PASS")

# ---------------------------
# Rootkit Scanner
# ---------------------------

def check_rootkit():

    rk=run_command("which rkhunter")

    if rk!="":
        add_result("Rootkit Scanner Installed","PASS")

    else:
        add_result(
            "Rootkit Scanner Installed",
            "FAIL",
            "Install rkhunter"
        )

# ---------------------------
# CVE Vulnerability Scan
# ---------------------------

def check_vulnerabilities():

    vulns=run_command(
        "debsecan --suite=$(lsb_release -cs) --only-fixed"
    )

    if vulns.strip()=="":
        add_result("Known Vulnerabilities","PASS")

    else:
        add_result(
            "Known Vulnerabilities",
            "WARNING",
            "Run sudo apt update && sudo apt upgrade"
        )

# ---------------------------
# DPDP Compliance
# ---------------------------

def check_dpdp():

    logging=run_command("systemctl is-active rsyslog")

    if "active" in logging:
        add_result("System Logging Enabled","PASS")
    else:
        add_result(
            "System Logging Enabled",
            "FAIL",
            "Enable rsyslog"
        )

    encryption=run_command("which gpg")

    if encryption!="":
        add_result("Encryption Tool Installed","PASS")
    else:
        add_result(
            "Encryption Tool Installed",
            "FAIL",
            "Install GnuPG"
        )

    if os.path.exists("/etc/sudoers"):
        add_result("Access Control Configured","PASS")
    else:
        add_result(
            "Access Control Configured",
            "FAIL",
            "Check sudoers file"
        )

# ---------------------------
# Report Generator
# ---------------------------

def generate_report(info):

    os.makedirs("reports",exist_ok=True)

    txt="reports/audit_report.txt"
    html="reports/audit_report.html"

    status="Secure"

    if score<50:
        status="Vulnerable"
    elif score<80:
        status="Moderate"

    with open(txt,"w") as f:

        f.write("Linux Security Audit Report\n\n")

        for k,v in info.items():
            f.write(f"{k}: {v}\n")

        f.write("\nChecks\n")

        for r in results:
            f.write(f"{r['check']} : {r['status']}\n")

        f.write(f"\nSecurity Score: {score}\n")
        f.write(f"System Status: {status}")

    with open(html,"w") as f:

        f.write("<html><body>")
        f.write("<h1>Linux Security Audit Report</h1>")

        for k,v in info.items():
            f.write(f"<p><b>{k}</b>: {v}</p>")

        f.write("<h2>Checks</h2><ul>")

        for r in results:

            color="green"

            if r["status"]=="FAIL":
                color="red"
            elif r["status"]=="WARNING":
                color="orange"

            f.write(
                f"<li style='color:{color}'>{r['check']} : {r['status']}</li>"
            )

        f.write("</ul>")
        f.write(f"<h2>Security Score: {score}</h2>")
        f.write("</body></html>")

# ---------------------------
# Dashboard Display
# ---------------------------

def display_results():

    output.delete("1.0",tk.END)

    passes=sum(1 for r in results if r["status"]=="PASS")
    fails=sum(1 for r in results if r["status"]=="FAIL")

    output.insert(tk.END,"Audit Completed\n\n")

    for r in results:

        color="green"

        if r["status"]=="FAIL":
            color="red"
        elif r["status"]=="WARNING":
            color="orange"

        output.insert(
            tk.END,
            f"{r['check']} : {r['status']}\n",
            color
        )

    output.insert(tk.END,"\n")

    output.insert(tk.END,f"Checks Passed: {passes}\n")
    output.insert(tk.END,f"Checks Failed: {fails}\n")

    output.insert(tk.END,f"\nSecurity Score: {score}/100\n")

    output.tag_config("green",foreground="green")
    output.tag_config("red",foreground="red")
    output.tag_config("orange",foreground="orange")

# ---------------------------
# Main Audit
# ---------------------------

def run_audit():

    global score,results

    score=0
    results=[]

    info=system_info()

    check_firewall()
    check_ssh()
    check_permissions()
    check_services()
    check_rootkit()
    check_vulnerabilities()
    check_dpdp()

    generate_report(info)

    display_results()

# ---------------------------
# GUI
# ---------------------------

root=tk.Tk()

root.title("Linux Hardening Audit Tool")
root.geometry("750x520")

title=tk.Label(
    root,
    text="Linux Security Hardening Audit Tool",
    font=("Arial",16)
)

title.pack(pady=10)

scan_button=tk.Button(
    root,
    text="Run Security Audit",
    font=("Arial",12),
    command=run_audit
)

scan_button.pack(pady=10)

output=tk.Text(root,height=25,width=90)

output.pack()

root.mainloop()

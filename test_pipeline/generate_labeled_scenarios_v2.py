#!/usr/bin/env python3
"""
generate_labeled_scenarios_v2.py

Generates 400+ labeled scenarios matching your ACTUAL labeled_scenarios.json
schema (nested Wazuh alert JSON, top-level id / ground_truth_verdict /
_hint_description), for accuracy_harness.py.

Ground truth is assigned DETERMINISTICALLY by which template generated the
scenario (see prior message for why: random ground truth makes accuracy
numbers meaningless). No manual labeling needed.

Run:
    python3 generate_labeled_scenarios_v2.py --count 400 --out labeled_scenarios.json
"""

import argparse
import ipaddress
import json
import random
import re
from datetime import datetime, timedelta, timezone

random.seed(42)

AGENTS = [
    {"id": "001", "name": "wazuh-server", "ip": "192.168.80.1"},
    {"id": "002", "name": "kali", "ip": "192.168.80.129"},
    {"id": "003", "name": "web-01", "ip": "192.168.80.140"},
    {"id": "004", "name": "db-01", "ip": "192.168.80.145"},
]
LEGIT_USERS = ["kali", "harshal", "neeraj", "utkarsh", "deploy", "svc_backup"]
ATTACK_USERS = ["root", "admin", "administrator", "test", "oracle", "postgres"]
COMPLIANCE = {
    "pci_dss": ["10.2.5", "10.2.2", "10.6.1"],
    "gpg13": ["7.6", "7.8", "7.13"],
    "gdpr": ["IV_32.2"],
    "hipaa": ["164.312.b"],
    "nist_800_53": ["AU.14", "AC.7", "AC.6"],
    "tsc": ["CC6.8", "CC7.2", "CC7.3"],
}

def rand_ip(private=True):
    if private:
        return f"192.168.{random.randint(0,80)}.{random.randint(2,254)}"
    return str(ipaddress.IPv4Address(random.randint(0x01000000, 0xdfffffff)))

def rand_ts(days_back=14):
    base = datetime.now(timezone.utc)
    delta = timedelta(days=random.uniform(0, days_back), seconds=random.randint(0, 86400))
    return (base - delta).strftime("%Y-%m-%dT%H:%M:%S.") + f"{random.randint(0,999):03d}+0000"

def slugify(text, maxlen=40):
    s = re.sub(r"[^a-zA-Z0-9]+", "_", text.lower()).strip("_")
    return s[:maxlen].rstrip("_")

def base_alert(agent, rule_id, level, description, mitre_id, mitre_tactic, mitre_technique,
                groups, full_log, program_name, decoder_name, data, location,
                firedtimes=1, decoder_parent=None, ftscomment=None):
    return {
        "timestamp": rand_ts(),
        "rule": {
            "level": level,
            "description": description,
            "id": rule_id,
            "mitre": {"id": [mitre_id] if mitre_id else [], "tactic": mitre_tactic, "technique": mitre_technique},
            "firedtimes": firedtimes,
            "mail": level >= 12,
            "groups": groups,
            **COMPLIANCE,
        },
        "agent": agent,
        "manager": {"name": "wazuh.manager"},
        "id": f"{random.randint(1700000000,1799999999)}.{random.randint(10000,99999)}",
        "full_log": full_log,
        "predecoder": {"program_name": program_name, "timestamp": rand_ts()},
        "decoder": {"parent": decoder_parent or program_name, "name": decoder_name, **({"ftscomment": ftscomment} if ftscomment else {})},
        "data": data,
        "location": location,
    }

TEMPLATES = []
def template(name, weight=1):
    def deco(fn):
        TEMPLATES.append((name, weight, fn))
        return fn
    return deco

# ---------------- TRUE POSITIVE ----------------

@template("ssh_bruteforce_success", 3)
def t1():
    ip = rand_ip(False); user = random.choice(ATTACK_USERS); agent = random.choice(AGENTS)
    n = random.randint(15, 400)
    alert = base_alert(agent, "5715", 10, "Multiple SSH authentication failures followed by successful login.",
        "T1110.001", ["Credential Access"], ["Brute Force: Password Guessing"],
        ["authentication_failures", "syslog", "sshd"],
        f"sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {random.randint(1024,65000)} ssh2 (after {n} prior failures)",
        "sshd", "sshd", {"srcip": ip, "dstuser": user, "attempts": n}, "/var/log/auth.log", firedtimes=n)
    return alert, "TRUE POSITIVE", "SSH brute force succeeded after repeated failures."

@template("ssh_bruteforce_failed", 3)
def t2():
    ip = rand_ip(False); user = random.choice(ATTACK_USERS); agent = random.choice(AGENTS)
    n = random.randint(20, 500)
    alert = base_alert(agent, "5712", 10, "SSH brute force attack.",
        "T1110.001", ["Credential Access"], ["Brute Force: Password Guessing"],
        ["authentication_failures", "syslog", "sshd"],
        f"sshd[{random.randint(1000,9999)}]: Failed password for {user} from {ip} port {random.randint(1024,65000)} ssh2",
        "sshd", "sshd", {"srcip": ip, "dstuser": user, "attempts": n}, "/var/log/auth.log", firedtimes=n)
    return alert, "TRUE POSITIVE", "Sustained failed SSH logins, no success, classic brute force."

@template("nmap_port_scan", 2)
def t3():
    ip = rand_ip(False); agent = random.choice(AGENTS)
    ports = random.randint(50, 65000)
    alert = base_alert(agent, "40101", 8, "Port scan detected (nmap signature).",
        "T1046", ["Discovery"], ["Network Service Discovery"],
        ["ids", "recon"],
        f"nmap scan signature: {ports} ports probed from {ip} in under 60s",
        "custom-nmap-decoder", "nmap-scan", {"srcip": ip, "ports_scanned": ports}, "/var/log/suricata/eve.json")
    return alert, "TRUE POSITIVE", "Aggressive port scan signature."

@template("nikto_web_scan", 2)
def t4():
    ip = rand_ip(False); agent = random.choice(AGENTS)
    alert = base_alert(agent, "31151", 9, "Nikto web scanner user-agent detected.",
        "T1595.002", ["Reconnaissance"], ["Active Scanning: Vulnerability Scanning"],
        ["web", "attacks"],
        f'{ip} - - [access] "GET /wp-login.php HTTP/1.1" 404 - "-" "Mozilla/5.00 (Nikto/2.5.0)"',
        "web-accesslog", "web-accesslog", {"srcip": ip, "user_agent": "Nikto/2.5.0"}, "/var/log/nginx/access.log")
    return alert, "TRUE POSITIVE", "Vulnerability scanner user-agent against web app."

@template("sqlmap_injection", 2)
def t5():
    ip = rand_ip(False); agent = random.choice(AGENTS)
    alert = base_alert(agent, "31104", 12, "SQL injection attempt detected.",
        "T1190", ["Initial Access"], ["Exploit Public-Facing Application"],
        ["web", "attack", "sql_injection"],
        f'{ip} - - [access] "GET /product?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users-- HTTP/1.1" 500',
        "web-accesslog", "web-accesslog", {"srcip": ip, "payload": "UNION SELECT"}, "/var/log/nginx/access.log")
    return alert, "TRUE POSITIVE", "UNION-based SQL injection payload observed."

@template("syn_flood", 2)
def t6():
    ip = rand_ip(False); agent = random.choice(AGENTS)
    pps = random.randint(500, 20000)
    alert = base_alert(agent, "60101", 12, "SYN flood detected.",
        "T1498.001", ["Impact"], ["Network Denial of Service: Direct Network Flood"],
        ["ids", "dos"],
        f"SYN flood from {ip}: {pps} SYN/sec to port 80, no completed handshakes",
        "custom-netflow", "netflow-anomaly", {"srcip": ip, "pps": pps}, "/var/log/suricata/eve.json")
    return alert, "TRUE POSITIVE", "SYN flood pattern, high packet rate, no handshakes."

@template("unauthorized_sudo", 2)
def t7():
    ip = rand_ip(True); user = random.choice(ATTACK_USERS); agent = random.choice(AGENTS)
    alert = base_alert(agent, "5401", 13, "Unauthorized sudo attempt, user not in sudoers.",
        "T1548.003", ["Privilege Escalation", "Defense Evasion"], ["Sudo and Sudo Caching"],
        ["syslog", "sudo"],
        f"sudo: {user} : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/bash",
        "sudo", "sudo", {"srcuser": user, "dstuser": "root", "command": "/bin/bash"}, "/var/log/auth.log")
    return alert, "TRUE POSITIVE", "Sudo attempt by a user outside the sudoers policy."

# ---------------- FALSE POSITIVE (benign) ----------------

@template("benign_sudo_root_success", 5)
def t8():
    ip = rand_ip(True); user = random.choice(LEGIT_USERS); agent = random.choice(AGENTS)
    cmd = random.choice(["/usr/bin/apt install p7zip-full", "/usr/bin/apt update",
                          "/usr/sbin/systemctl restart sshd", "/usr/bin/apt upgrade -y"])
    alert = base_alert(agent, "5402", 3, "Successful sudo to ROOT executed.",
        "T1548.003", ["Privilege Escalation", "Defense Evasion"], ["Sudo and Sudo Caching"],
        ["syslog", "sudo"],
        f"sudo:     {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}",
        "sudo", "sudo", {"srcuser": user, "dstuser": "root", "command": cmd}, "/var/log/auth.log",
        ftscomment="First time user executed the sudo command")
    return alert, "FALSE POSITIVE", "Routine authorized sudo command by a known user."

@template("benign_ssh_login", 5)
def t9():
    ip = rand_ip(True); user = random.choice(LEGIT_USERS); agent = random.choice(AGENTS)
    alert = base_alert(agent, "5715", 3, "sshd: authentication success.",
        None, [], [],
        ["authentication_success", "syslog", "sshd"],
        f"sshd[{random.randint(1000,9999)}]: Accepted publickey for {user} from {ip} port {random.randint(1024,65000)} ssh2",
        "sshd", "sshd", {"srcip": ip, "dstuser": user}, "/var/log/auth.log")
    return alert, "FALSE POSITIVE", "Normal SSH login from a known internal IP, single attempt."

@template("benign_package_update", 3)
def t10():
    agent = random.choice(AGENTS)
    pkg = random.choice(["openssl", "curl", "libc6", "python3", "nginx"])
    alert = base_alert(agent, "2902", 2, "Package(s) upgraded.",
        None, [], [],
        ["syslog", "package_management"],
        f"apt: upgraded {pkg} to latest version",
        "apt", "apt", {"package": pkg}, "/var/log/apt/history.log")
    return alert, "FALSE POSITIVE", "Routine scheduled package update."

@template("benign_cron_backup", 3)
def t11():
    agent = random.choice(AGENTS)
    alert = base_alert(agent, "2901", 2, "Cron job completed successfully.",
        None, [], [],
        ["syslog", "cron"],
        "CRON[12345]: (root) CMD (rsync -a /data /backup)",
        "cron", "cron", {"command": "rsync -a /data /backup"}, "/var/log/syslog")
    return alert, "FALSE POSITIVE", "Scheduled backup job, no anomaly."

@template("benign_health_check", 3)
def t12():
    ip = rand_ip(True); agent = random.choice(AGENTS)
    alert = base_alert(agent, "40101", 4, "Single TCP connect, monitoring probe.",
        None, [], [],
        ["ids"],
        f"single connect to port 8000 from monitoring host {ip}",
        "custom-netflow", "netflow-anomaly", {"srcip": ip, "ports_scanned": 1}, "/var/log/suricata/eve.json")
    return alert, "FALSE POSITIVE", "Single-port connect consistent with a health-check probe, not a scan."

# ---------------- NEEDS INVESTIGATION (ambiguous) ----------------

@template("unusual_login_hour", 2)
def t13():
    ip = rand_ip(True); user = random.choice(LEGIT_USERS); agent = random.choice(AGENTS)
    alert = base_alert(agent, "5715", 6, "sshd: authentication success outside normal hours.",
        None, [], [],
        ["authentication_success", "syslog", "sshd"],
        f"sshd[{random.randint(1000,9999)}]: Accepted publickey for {user} from {ip} port {random.randint(1024,65000)} ssh2 at 03:47",
        "sshd", "sshd", {"srcip": ip, "dstuser": user}, "/var/log/auth.log")
    return alert, "NEEDS INVESTIGATION", "Valid credentials but login timing is anomalous for this user."

@template("known_user_new_external_ip", 2)
def t14():
    ip = rand_ip(False); user = random.choice(LEGIT_USERS); agent = random.choice(AGENTS)
    alert = base_alert(agent, "5715", 7, "sshd: authentication success from unseen external IP.",
        "T1078", ["Defense Evasion", "Persistence"], ["Valid Accounts"],
        ["authentication_success", "syslog", "sshd"],
        f"sshd[{random.randint(1000,9999)}]: Accepted publickey for {user} from {ip} port {random.randint(1024,65000)} ssh2",
        "sshd", "sshd", {"srcip": ip, "dstuser": user}, "/var/log/auth.log")
    return alert, "NEEDS INVESTIGATION", "Legitimate account logging in from a previously unseen external IP."

@template("low_and_slow_scan", 2)
def t15():
    ip = rand_ip(False); agent = random.choice(AGENTS)
    ports = random.randint(3, 15)
    alert = base_alert(agent, "40101", 5, "Low-rate port probe, below typical scan threshold.",
        "T1046", ["Discovery"], ["Network Service Discovery"],
        ["ids"],
        f"{ports} ports probed from {ip} over 10 minutes",
        "custom-netflow", "netflow-anomaly", {"srcip": ip, "ports_scanned": ports}, "/var/log/suricata/eve.json")
    return alert, "NEEDS INVESTIGATION", "Scan-like pattern but low rate could be benign network tooling."

@template("config_file_modified_no_ticket", 2)
def t16():
    ip = rand_ip(True); user = random.choice(LEGIT_USERS + ATTACK_USERS); agent = random.choice(AGENTS)
    f = random.choice(["/etc/ssh/sshd_config", "/etc/sudoers", "/etc/passwd"])
    alert = base_alert(agent, "550", 7, "Integrity checksum changed for a sensitive file.",
        "T1098", ["Persistence"], ["Account Manipulation"],
        ["syscheck", "syscheck_entry_modified"],
        f"File '{f}' checksum changed, modified by uid mapped to '{user}'",
        "syscheck", "syscheck", {"file": f, "user": user}, "syscheck")
    return alert, "NEEDS INVESTIGATION", "Sensitive config file changed with no associated change record."


def build_pool():
    pool = []
    for name, weight, fn in TEMPLATES:
        pool += [fn] * weight
    return pool

def generate(count):
    pool = build_pool()
    counters = {}
    scenarios = []
    for _ in range(count):
        fn = random.choice(pool)
        alert, verdict, hint = fn()
        name = fn.__name__
        counters[name] = counters.get(name, 0) + 1
        idx = len(scenarios)
        sid = f"scenario_{idx:03d}_{slugify(alert['rule']['description'])}"
        scenarios.append({
            "id": sid,
            "alert": alert,
            "ground_truth_verdict": verdict,
            "_hint_description": hint,
        })
    return scenarios

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=400)
    ap.add_argument("--out", type=str, default="labeled_scenarios.json")
    ap.add_argument("--dev-split", type=float, default=0.4)
    args = ap.parse_args()

    scenarios = generate(args.count)
    random.shuffle(scenarios)
    split_idx = int(len(scenarios) * args.dev_split)
    dev, test = scenarios[:split_idx], scenarios[split_idx:]

    with open(args.out, "w") as f:
        json.dump(scenarios, f, indent=2)
    dev_path = args.out.replace(".json", "_dev.json")
    test_path = args.out.replace(".json", "_test.json")
    with open(dev_path, "w") as f:
        json.dump(dev, f, indent=2)
    with open(test_path, "w") as f:
        json.dump(test, f, indent=2)

    counts = {}
    for s in scenarios:
        counts[s["ground_truth_verdict"]] = counts.get(s["ground_truth_verdict"], 0) + 1

    print(f"Generated {len(scenarios)} scenarios -> {args.out}")
    print(f"  dev  ({len(dev)}) -> {dev_path}")
    print(f"  test ({len(test)}) -> {test_path}")
    print("Ground truth distribution:", counts)

if __name__ == "__main__":
    main()

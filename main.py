import time
import os
import json
import sqlite3
import threading
import queue
from collections import defaultdict, deque
from log_generator import LogGenerator

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BLUE = "\033[94m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


class SOAREngine:
    def __init__(self):
        self.log_queue = queue.Queue()
        self.alerts = deque(maxlen=10)
        self.soar_actions = deque(maxlen=5)
        self.ssh_tracking = defaultdict(list)
        self.threat_intel_blacklist = {"185.220.101.5", "45.33.22.11"}
        self.init_database()
        self.load_rules()

    def init_database(self):
        self.db_conn = sqlite3.connect("cyber_security_center.db", check_same_thread=False)
        self.db_cursor = self.db_conn.cursor()
        self.db_cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT, severity TEXT, name TEXT, mitre TEXT, source TEXT
            )
        """)
        self.db_conn.commit()

    def load_rules(self):
        with open("rules.json", "r") as f:
            self.rules = {rule["rule_id"]: rule for rule in json.load(f)}

    def clear_console(self):
        os.system('cls' if os.name == 'nt' else 'clear')

    def trigger_soar_playbook(self, alert_name, severity, target):
        timestamp = time.strftime("%H:%M:%S")
        if severity == "CRITICAL":
            action = f"[{timestamp}] 🛡️ SOAR: Isolated compromised host/user '{target}'. Revoked Active Directory tokens."
            self.soar_actions.append(action)
        elif "Brute-Force" in alert_name or "Web" in alert_name:
            action = f"[{timestamp}] 🛡️ SOAR: Injected firewall rule: 'iptables -A INPUT -s {target} -j DROP' (IP Banned)."
            self.soar_actions.append(action)

    def render_ui(self, current_log):
        self.clear_console()
        print(f"{BLUE}{BOLD}===================================================================={RESET}")
        print(f"{BLUE}{BOLD}          Re7GHeR1k3 ENTERPRISE SOAR CENTER - LIVE CONSOLE              {RESET}")
        print(f"{BLUE}{BOLD}===================================================================={RESET}")

        print(f"\n{BOLD}[+] REAL-TIME INGESTION PIPELINE (QUEUE SIZE: {self.log_queue.qsize()}):{RESET}")
        log_line = f"| {current_log['timestamp']} | [{current_log['event_type'].upper()}] | SRC: {current_log['source_ip']}"
        if current_log['event_type'] == 'web_server':
            log_line += f" | URI: {current_log['request_uri'][:35]}..."
        elif current_log['event_type'] == 'endpoint_edr':
            log_line += f" | CMD: {current_log['process_name']}"
        elif current_log['event_type'] == 'firewall':
            log_line += f" | PAYLOAD: {current_log['bytes_sent'] / 1000000:.2f} MB"
        print(log_line)

        print(f"\n{RED}{BOLD}[!] ACTIVE MITRE ATT&CK CORRELATED INCIDENTS (SIEM):{RESET}")
        print("-" * 68)
        if not self.alerts:
            print(f"{GREEN}✔ Infrastructure is fully protected. Posture: SECURE.{RESET}")
        else:
            for alert in list(self.alerts)[-3:]:
                color = RED if alert['severity'] == 'CRITICAL' else YELLOW
                print(f"{color}{BOLD}[{alert['severity']}] {alert['name']} ({alert['mitre']}){RESET}")
                print(f"    └── {alert['desc']} [Target Host/User: {alert['ip']}]")
        print("-" * 68)

        print(f"\n{CYAN}{BOLD}[🛡️] AUTOMATED SOAR MITIGATION LOG (ACTIVE RESPONSE):{RESET}")
        if not self.soar_actions:
            print("Monitoring anomalies. Waiting for high-severity triggers...")
        else:
            for action in list(self.soar_actions):
                print(f"{CYAN}{action}{RESET}")

    def process_rules(self, log):
        ip = log['source_ip']
        current_time = time.time()
        is_ioc = ip in self.threat_intel_blacklist

        if log['event_type'] == 'ssh_login':
            if log['status'] == 'failed':
                self.ssh_tracking[ip].append(current_time)
                self.ssh_tracking[ip] = [t for t in self.ssh_tracking[ip] if current_time - t < 10]

                trigger_limit = 1 if is_ioc else 3
                if len(self.ssh_tracking[ip]) >= trigger_limit:
                    rule = self.rules["R001"]
                    desc = "Threat Intel Match! Known Threat Actor. " + rule["description"] if is_ioc else rule[
                        "description"]
                    alert = {"severity": rule["severity"], "name": rule["name"], "mitre": rule["mitre_technique"],
                             "desc": desc, "ip": ip}
                    self.alerts.append(alert)
                    self.write_to_db(rule, ip)
                    self.trigger_soar_playbook(rule["name"], rule["severity"], ip)

            elif log['status'] == 'success':
                self.ssh_tracking[ip] = [t for t in self.ssh_tracking[ip] if current_time - t < 10]
                if len(self.ssh_tracking[ip]) >= 2:
                    rule = self.rules["R002"]
                    alert = {"severity": rule["severity"], "name": rule["name"], "mitre": rule["mitre_technique"],
                             "desc": rule["description"], "ip": log["user"]}
                    self.alerts.append(alert)
                    self.write_to_db(rule, log["user"])
                    self.trigger_soar_playbook(rule["name"], rule["severity"], log["user"])
                self.ssh_tracking[ip].clear()

        elif log['event_type'] == 'firewall' and log.get('bytes_sent', 0) > 50000000:
            rule = self.rules["R003"]
            alert = {"severity": rule["severity"], "name": rule["name"], "mitre": rule["mitre_technique"],
                     "desc": f"{rule['description']} Size: {log['bytes_sent'] / 1000000:.1f} MB", "ip": ip}
            self.alerts.append(alert)
            self.write_to_db(rule, ip)
            self.trigger_soar_playbook(rule["name"], rule["severity"], ip)

        elif log['event_type'] == 'web_server':
            uri = log.get('request_uri', '').lower()
            if "union select" in uri or "<script>" in uri or "../" in uri:
                rule = self.rules["R004"]
                attack_type = "SQLi" if "union" in uri else ("XSS" if "script" in uri else "Directory Traversal")
                alert = {"severity": rule["severity"], "name": rule["name"], "mitre": rule["mitre_technique"],
                         "desc": f"{rule['description']} Pattern: {attack_type}", "ip": ip}
                self.alerts.append(alert)
                self.write_to_db(rule, ip)
                self.trigger_soar_playbook(rule["name"], rule["severity"], ip)

        elif log['event_type'] == 'endpoint_edr':
            proc = log.get('process_name', '').lower()
            if "mimikatz" in proc or "nc -" in proc or "-encodedcommand" in proc:
                rule = self.rules["R005"]
                alert = {"severity": rule["severity"], "name": rule["name"], "mitre": rule["mitre_technique"],
                         "desc": f"{rule['description']} Process payload: '{log['process_name']}'",
                         "ip": log['source_ip']}
                self.alerts.append(alert)
                self.write_to_db(rule, log["user"])
                self.trigger_soar_playbook(rule["name"], rule["severity"], log["user"])

    def write_to_db(self, rule, source):
        self.db_cursor.execute(
            "INSERT INTO security_alerts (timestamp, severity, name, mitre, source) VALUES (DATETIME('now'), ?, ?, ?, ?)",
            (rule["severity"], rule["name"], rule["mitre_technique"], source)
        )
        self.db_conn.commit()

    def _ingestion_worker(self):
        gen = LogGenerator()
        while True:
            self.log_queue.put(gen.generate_event())
            time.sleep(0.5)

    def start(self):
        threading.Thread(target=self._ingestion_worker, daemon=True).start()
        try:
            while True:
                if not self.log_queue.empty():
                    raw_log = self.log_queue.get()
                    self.process_rules(raw_log)
                    self.render_ui(raw_log)
                    self.log_queue.task_done()
                time.sleep(0.1)
        except KeyboardInterrupt:
            print(f"\n{BLUE}[*] SOAR Engine shut down. Database connection closed safely.{RESET}")
            self.db_conn.close()


if __name__ == "__main__":
    engine = SOAREngine()
    engine.start()
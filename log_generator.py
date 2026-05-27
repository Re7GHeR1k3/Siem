import random
from datetime import datetime

class LogGenerator:
    def __init__(self):
        self.normal_ips = ["192.168.1.50", "10.0.0.12", "192.168.1.115"]
        self.attacker_ip = "185.220.101.5"
        self.users = ["admin", "root", "v.nagush", "service_account"]
        self.brute_stage = 0
        self.web_uris = ["/index.html", "/login", "/products?id=12", "/assets/logo.png", "/about"]
        self.web_attacks = [
            "/products?id=1' UNION SELECT username, password FROM users --",
            "/search?q=<script>alert(document.cookie)</script>",
            "/download?file=../../../../etc/passwd"
        ]
        self.normal_processes = ["chrome.exe", "svchost.exe", "python3", "nginx", "slack.exe"]
        self.malicious_processes = ["mimikatz.exe", "nc -lvnp 4444", "powershell.exe -nop -w hidden -encodedcommand"]

    def generate_event(self):
        log_type = random.choice(["firewall", "ssh_login", "web_server", "endpoint_edr"])
        if random.random() > 0.25:
            return self._generate_normal_log(log_type)
        else:
            return self._generate_attack_log(log_type)

    def _generate_normal_log(self, log_type):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if log_type == "firewall":
            return {
                "timestamp": timestamp, "event_type": "firewall",
                "source_ip": random.choice(self.normal_ips), "bytes_sent": random.randint(100, 8000), "status": "allowed"
            }
        elif log_type == "ssh_login":
            return {
                "timestamp": timestamp, "event_type": "ssh_login",
                "source_ip": random.choice(self.normal_ips), "user": random.choice(self.users), "status": "success"
            }
        elif log_type == "web_server":
            return {
                "timestamp": timestamp, "event_type": "web_server",
                "source_ip": random.choice(self.normal_ips), "request_uri": random.choice(self.web_uris), "status_code": 200
            }
        else:
            return {
                "timestamp": timestamp, "event_type": "endpoint_edr",
                "source_ip": "192.168.1.50", "process_name": random.choice(self.normal_processes), "user": "v.nagush"
            }

    def _generate_attack_log(self, log_type):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if log_type == "ssh_login" or self.brute_stage > 0:
            if self.brute_stage < 3:
                self.brute_stage += 1
                return {
                    "timestamp": timestamp, "event_type": "ssh_login",
                    "source_ip": self.attacker_ip, "user": "root", "status": "failed"
                }
            else:
                self.brute_stage = 0
                return {
                    "timestamp": timestamp, "event_type": "ssh_login",
                    "source_ip": self.attacker_ip, "user": "root", "status": "success"
                }
        elif log_type == "web_server":
            return {
                "timestamp": timestamp, "event_type": "web_server",
                "source_ip": self.attacker_ip, "request_uri": random.choice(self.web_attacks), "status_code": 200
            }
        elif log_type == "endpoint_edr":
            return {
                "timestamp": timestamp, "event_type": "endpoint_edr",
                "source_ip": "192.168.1.50", "process_name": random.choice(self.malicious_processes), "user": "SYSTEM"
            }
        else:
            return {
                "timestamp": timestamp, "event_type": "firewall",
                "source_ip": "192.168.1.50", "bytes_sent": random.randint(85000000, 99000000), "status": "allowed"
            }
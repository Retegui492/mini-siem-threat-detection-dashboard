import csv
import random
from datetime import datetime, timedelta

OUTPUT_FILE = "data/sample_logs.csv"
TOTAL_NORMAL_EVENTS = 700

COLUMNS = [
    "event_id",
    "timestamp",
    "source_ip",
    "destination_ip",
    "hostname",
    "username",
    "session_id",
    "event_type",
    "process",
    "protocol",
    "destination_port",
    "status",
    "severity",
    "country",
    "user_agent",
    "action",
    "log_source",
    "message",
]

INTERNAL_IPS = ["192.168.1.10", "192.168.1.15", "192.168.1.20", "10.0.0.5", "10.0.0.8"]
SUSPICIOUS_IPS = ["203.0.113.10", "185.220.101.45", "45.155.205.233", "91.240.118.172"]

DESTINATION_IPS = ["192.168.1.100", "192.168.1.101", "10.0.0.10"]

HOSTNAMES = ["WEB01", "WEB02", "DB01", "FW01", "AUTH01"]

USERNAMES = ["jhonatan", "admin", "root", "analyst", "guest", "service_account"]

USER_AGENTS = [
    "Mozilla/5.0",
    "Chrome/126.0",
    "Firefox/127.0",
    "curl/8.5.0",
    "OpenSSH_9.6",
    "Nmap Scripting Engine",
]


def create_event(
    event_number,
    timestamp,
    source_ip,
    destination_ip,
    hostname,
    username,
    session_id,
    event_type,
    process,
    protocol,
    destination_port,
    status,
    severity,
    country,
    user_agent,
    action,
    log_source,
    message,
):
    return {
        "event_id": f"EVT-{event_number:06d}",
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "hostname": hostname,
        "username": username,
        "session_id": session_id,
        "event_type": event_type,
        "process": process,
        "protocol": protocol,
        "destination_port": destination_port,
        "status": status,
        "severity": severity,
        "country": country,
        "user_agent": user_agent,
        "action": action,
        "log_source": log_source,
        "message": message,
    }


def generate_normal_events(start_event_number, base_time, total_events):
    events = []

    for i in range(total_events):
        timestamp = base_time + timedelta(minutes=random.randint(0, 720), seconds=random.randint(0, 59))

        event_type = random.choice(["login", "ssh", "http_request", "dns_query"])
        protocol = random.choice(["TCP", "HTTP", "HTTPS", "SSH", "UDP"])
        destination_port = random.choice([22, 53, 80, 443, 8080])

        event = create_event(
            event_number=start_event_number + i,
            timestamp=timestamp,
            source_ip=random.choice(INTERNAL_IPS),
            destination_ip=random.choice(DESTINATION_IPS),
            hostname=random.choice(HOSTNAMES),
            username=random.choice(USERNAMES),
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_type=event_type,
            process=random.choice(["sshd", "apache2", "nginx", "systemd-resolved"]),
            protocol=protocol,
            destination_port=destination_port,
            status=random.choice(["success", "success", "success", "failed"]),
            severity=random.choice(["Low", "Low", "Low", "Medium"]),
            country=random.choice(["Brazil", "United States", "Germany"]),
            user_agent=random.choice(USER_AGENTS[:4]),
            action=random.choice(["allowed", "allowed", "logged"]),
            log_source=random.choice(["SSH", "Apache", "Nginx", "Syslog", "DNS"]),
            message="Normal user activity detected",
        )

        events.append(event)

    return events


def generate_brute_force_events(start_event_number, base_time):
    events = []
    attacker_ip = random.choice(SUSPICIOUS_IPS)
    target_user = random.choice(["admin", "root", "service_account"])
    session_id = f"SID-{random.randint(100000, 999999)}"

    for i in range(100):
        timestamp = base_time + timedelta(hours=1, seconds=i * 6)

        events.append(create_event(
            start_event_number + i,
            timestamp,
            attacker_ip,
            random.choice(DESTINATION_IPS),
            random.choice(["AUTH01", "WEB01", "DB01"]),
            target_user,
            session_id,
            "brute_force",
            "sshd",
            "SSH",
            22,
            "failed",
            "High",
            random.choice(["Russia", "China", "Netherlands"]),
            "OpenSSH_9.6",
            "detected",
            "SSH",
            "Multiple failed SSH login attempts detected",
        ))

    return events


def generate_port_scan_events(start_event_number, base_time):
    events = []
    scanner_ip = random.choice(SUSPICIOUS_IPS)
    scanned_ports = [21, 22, 23, 25, 53, 80, 139, 443, 445, 3306, 3389, 8080]

    for i in range(80):
        timestamp = base_time + timedelta(hours=2, seconds=i * 4)

        events.append(create_event(
            start_event_number + i,
            timestamp,
            scanner_ip,
            random.choice(DESTINATION_IPS),
            random.choice(["WEB01", "WEB02", "DB01"]),
            "unknown",
            f"SID-{random.randint(100000, 999999)}",
            "port_scan",
            "firewall",
            "TCP",
            random.choice(scanned_ports),
            "blocked",
            "High",
            random.choice(["Russia", "China", "Netherlands"]),
            "Nmap Scripting Engine",
            "blocked",
            "Firewall",
            "Multiple connection attempts to different ports detected",
        ))

    return events


def generate_http_attack_events(start_event_number, base_time):
    events = []
    attacker_ip = random.choice(SUSPICIOUS_IPS)

    for i in range(50):
        timestamp = base_time + timedelta(hours=3, seconds=i * 10)

        events.append(create_event(
            start_event_number + i,
            timestamp,
            attacker_ip,
            random.choice(DESTINATION_IPS),
            random.choice(["WEB01", "WEB02"]),
            "anonymous",
            f"SID-{random.randint(100000, 999999)}",
            "http_request",
            random.choice(["apache2", "nginx"]),
            random.choice(["HTTP", "HTTPS"]),
            random.choice([80, 443]),
            random.choice(["failed", "blocked"]),
            random.choice(["Medium", "High"]),
            random.choice(["Russia", "China", "Netherlands"]),
            random.choice(["curl/8.5.0", "Mozilla/5.0"]),
            random.choice(["blocked", "detected"]),
            random.choice(["Apache", "Nginx"]),
            "Suspicious HTTP request detected",
        ))

    return events


def generate_suspicious_country_events(start_event_number, base_time):
    events = []

    for i in range(30):
        timestamp = base_time + timedelta(hours=4, minutes=i)

        events.append(create_event(
            start_event_number + i,
            timestamp,
            random.choice(SUSPICIOUS_IPS),
            random.choice(DESTINATION_IPS),
            random.choice(["AUTH01", "WEB01"]),
            random.choice(["admin", "root"]),
            f"SID-{random.randint(100000, 999999)}",
            "suspicious_login",
            "sshd",
            "SSH",
            22,
            random.choice(["success", "failed"]),
            random.choice(["High", "Critical"]),
            random.choice(["Russia", "China", "Netherlands"]),
            "OpenSSH_9.6",
            "detected",
            "SSH",
            "Login attempt from suspicious country",
        ))

    return events


def generate_icmp_events(start_event_number, base_time):
    events = []
    source_ip = random.choice(SUSPICIOUS_IPS)

    for i in range(40):
        timestamp = base_time + timedelta(hours=5, seconds=i * 2)

        events.append(create_event(
            start_event_number + i,
            timestamp,
            source_ip,
            random.choice(DESTINATION_IPS),
            "FW01",
            "unknown",
            f"SID-{random.randint(100000, 999999)}",
            "icmp_sweep",
            "firewall",
            "ICMP",
            0,
            "blocked",
            "Medium",
            random.choice(["Russia", "China", "Netherlands"]),
            "ping",
            "blocked",
            "Firewall",
            "Multiple ICMP requests detected",
        ))

    return events


def save_events_to_csv(events):
    with open(OUTPUT_FILE, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(events)


def main():
    base_time = datetime(2026, 6, 11, 8, 0, 0)

    events = []
    event_number = 1

    normal_events = generate_normal_events(event_number, base_time, TOTAL_NORMAL_EVENTS)
    events.extend(normal_events)
    event_number += len(normal_events)

    brute_force_events = generate_brute_force_events(event_number, base_time)
    events.extend(brute_force_events)
    event_number += len(brute_force_events)

    port_scan_events = generate_port_scan_events(event_number, base_time)
    events.extend(port_scan_events)
    event_number += len(port_scan_events)

    http_attack_events = generate_http_attack_events(event_number, base_time)
    events.extend(http_attack_events)
    event_number += len(http_attack_events)

    suspicious_country_events = generate_suspicious_country_events(event_number, base_time)
    events.extend(suspicious_country_events)
    event_number += len(suspicious_country_events)

    icmp_events = generate_icmp_events(event_number, base_time)
    events.extend(icmp_events)

    random.shuffle(events)

    save_events_to_csv(events)

    print(f"[+] {len(events)} events generated successfully.")
    print(f"[+] Output file: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
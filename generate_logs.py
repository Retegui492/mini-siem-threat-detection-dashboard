import csv
import random
from datetime import datetime, timedelta

OUTPUT_FILE = "data/sample_logs.csv"

TOTAL_NORMAL_EVENTS = 700
TOTAL_BRUTE_FORCE_EVENTS = 100
TOTAL_PORT_SCAN_EVENTS = 80
TOTAL_HTTP_ATTACK_EVENTS = 50
TOTAL_SUSPICIOUS_LOGIN_EVENTS = 30
TOTAL_ICMP_EVENTS = 40

COLUMNS = [
    "event_id",
    "timestamp",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "hostname",
    "username",
    "session_id",
    "event_category",
    "event_outcome",
    "process",
    "process_id",
    "protocol",
    "status",
    "severity",
    "country",
    "user_agent",
    "http_method",
    "url",
    "service",
    "action",
    "log_source",
    "bytes_sent",
    "bytes_received",
    "asset_criticality",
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
    source_port,
    destination_ip,
    destination_port,
    hostname,
    username,
    session_id,
    event_category,
    event_outcome,
    process,
    process_id,
    protocol,
    status,
    severity,
    country,
    user_agent,
    http_method,
    url,
    service,
    action,
    log_source,
    bytes_sent,
    bytes_received,
    asset_criticality,
    message,
):
    return {
        "event_id": f"EVT-{event_number:06d}",
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "hostname": hostname,
        "username": username,
        "session_id": session_id,
        "event_category": event_category,
        "event_outcome": event_outcome,
        "process": process,
        "process_id": process_id,
        "protocol": protocol,
        "status": status,
        "severity": severity,
        "country": country,
        "user_agent": user_agent,
        "http_method": http_method,
        "url": url,
        "service": service,
        "action": action,
        "log_source": log_source,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "asset_criticality": asset_criticality,
        "message": message,
    }


def generate_normal_events(start_event_number, base_time):
    events = []

    for i in range(TOTAL_NORMAL_EVENTS):
        protocol = random.choice(["TCP", "HTTP", "HTTPS", "SSH", "UDP"])
        destination_port = random.choice([22, 53, 80, 443, 8080])

        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(minutes=random.randint(0, 720), seconds=random.randint(0, 59)),
            source_ip=random.choice(INTERNAL_IPS),
            source_port=random.randint(1024, 65535),
            destination_ip=random.choice(DESTINATION_IPS),
            destination_port=destination_port,
            hostname=random.choice(HOSTNAMES),
            username=random.choice(USERNAMES),
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category=random.choice(["authentication", "network", "web", "system"]),
            event_outcome=random.choice(["success", "success", "success", "failure"]),
            process=random.choice(["sshd", "apache2", "nginx", "systemd-resolved"]),
            process_id=random.randint(1000, 9999),
            protocol=protocol,
            status=random.choice(["success", "success", "success", "failed"]),
            severity=random.choice(["Low", "Low", "Low", "Medium"]),
            country=random.choice(["Brazil", "United States", "Germany"]),
            user_agent=random.choice(USER_AGENTS[:4]),
            http_method=random.choice(["GET", "POST", "-"]),
            url=random.choice(["/", "/login", "/api/status", "-", "/dashboard"]),
            service=random.choice(["ssh", "apache", "nginx", "dns"]),
            action=random.choice(["allowed", "allowed", "logged"]),
            log_source=random.choice(["SSH", "Apache", "Nginx", "Syslog", "DNS"]),
            bytes_sent=random.randint(100, 5000),
            bytes_received=random.randint(100, 10000),
            asset_criticality=random.choice(["Low", "Medium"]),
            message="Normal user activity detected",
        ))

    return events


def generate_failed_login_burst(start_event_number, base_time):
    events = []
    attacker_ip = random.choice(SUSPICIOUS_IPS)
    target_user = random.choice(["admin", "root", "service_account"])
    target_ip = random.choice(DESTINATION_IPS)
    hostname = random.choice(["AUTH01", "WEB01", "DB01"])

    for i in range(TOTAL_BRUTE_FORCE_EVENTS):
        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(hours=1, seconds=i * 6),
            source_ip=attacker_ip,
            source_port=random.randint(1024, 65535),
            destination_ip=target_ip,
            destination_port=22,
            hostname=hostname,
            username=target_user,
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category="authentication",
            event_outcome="failure",
            process="sshd",
            process_id=random.randint(1000, 9999),
            protocol="SSH",
            status="failed",
            severity="Medium",
            country=random.choice(["Russia", "China", "Netherlands"]),
            user_agent="OpenSSH_9.6",
            http_method="-",
            url="-",
            service="ssh",
            action="logged",
            log_source="SSH",
            bytes_sent=random.randint(50, 300),
            bytes_received=random.randint(50, 500),
            asset_criticality=random.choice(["Medium", "High"]),
            message="Failed SSH authentication attempt",
        ))

    return events


def generate_connection_attempts(start_event_number, base_time):
    events = []
    scanner_ip = random.choice(SUSPICIOUS_IPS)
    target_ip = random.choice(DESTINATION_IPS)
    hostname = random.choice(["WEB01", "WEB02", "DB01"])
    scanned_ports = [21, 22, 23, 25, 53, 80, 139, 443, 445, 3306, 3389, 8080]

    for i in range(TOTAL_PORT_SCAN_EVENTS):
        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(hours=2, seconds=i * 4),
            source_ip=scanner_ip,
            source_port=random.randint(1024, 65535),
            destination_ip=target_ip,
            destination_port=scanned_ports[i % len(scanned_ports)],
            hostname=hostname,
            username="unknown",
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category="network",
            event_outcome="failure",
            process="firewall",
            process_id=random.randint(1000, 9999),
            protocol="TCP",
            status="blocked",
            severity="Medium",
            country=random.choice(["Russia", "China", "Netherlands"]),
            user_agent="Nmap Scripting Engine",
            http_method="-",
            url="-",
            service="firewall",
            action="blocked",
            log_source="Firewall",
            bytes_sent=random.randint(40, 200),
            bytes_received=random.randint(40, 300),
            asset_criticality=random.choice(["Medium", "High"]),
            message="Connection attempt detected",
        ))

    return events


def generate_suspicious_http_requests(start_event_number, base_time):
    events = []
    attacker_ip = random.choice(SUSPICIOUS_IPS)

    for i in range(TOTAL_HTTP_ATTACK_EVENTS):
        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(hours=3, seconds=i * 10),
            source_ip=attacker_ip,
            source_port=random.randint(1024, 65535),
            destination_ip=random.choice(DESTINATION_IPS),
            destination_port=random.choice([80, 443]),
            hostname=random.choice(["WEB01", "WEB02"]),
            username="anonymous",
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category="web",
            event_outcome="failure",
            process=random.choice(["apache2", "nginx"]),
            process_id=random.randint(1000, 9999),
            protocol=random.choice(["HTTP", "HTTPS"]),
            status=random.choice(["failed", "blocked"]),
            severity=random.choice(["Medium", "High"]),
            country=random.choice(["Russia", "China", "Netherlands"]),
            user_agent=random.choice(["curl/8.5.0", "Mozilla/5.0"]),
            http_method=random.choice(["GET", "POST"]),
            url=random.choice(["/admin", "/wp-login.php", "/.env", "/login"]),
            service=random.choice(["apache", "nginx"]),
            action=random.choice(["blocked", "logged"]),
            log_source=random.choice(["Apache", "Nginx"]),
            bytes_sent=random.randint(500, 5000),
            bytes_received=random.randint(100, 3000),
            asset_criticality=random.choice(["Medium", "High"]),
            message="Suspicious HTTP request detected",
        ))

    return events


def generate_suspicious_login_events(start_event_number, base_time):
    events = []

    for i in range(TOTAL_SUSPICIOUS_LOGIN_EVENTS):
        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(hours=4, minutes=i),
            source_ip=random.choice(SUSPICIOUS_IPS),
            source_port=random.randint(1024, 65535),
            destination_ip=random.choice(DESTINATION_IPS),
            destination_port=22,
            hostname=random.choice(["AUTH01", "WEB01"]),
            username=random.choice(["admin", "root"]),
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category="authentication",
            event_outcome=random.choice(["success", "failure"]),
            process="sshd",
            process_id=random.randint(1000, 9999),
            protocol="SSH",
            status=random.choice(["success", "failed"]),
            severity=random.choice(["Medium", "High"]),
            country=random.choice(["Russia", "China", "Netherlands"]),
            user_agent="OpenSSH_9.6",
            http_method="-",
            url="-",
            service="ssh",
            action="logged",
            log_source="SSH",
            bytes_sent=random.randint(50, 500),
            bytes_received=random.randint(50, 800),
            asset_criticality=random.choice(["High", "Critical"]),
            message="SSH login attempt from external country",
        ))

    return events


def generate_icmp_requests(start_event_number, base_time):
    events = []
    source_ip = random.choice(SUSPICIOUS_IPS)

    for i in range(TOTAL_ICMP_EVENTS):
        events.append(create_event(
            event_number=start_event_number + i,
            timestamp=base_time + timedelta(hours=5, seconds=i * 2),
            source_ip=source_ip,
            source_port=0,
            destination_ip=random.choice(DESTINATION_IPS),
            destination_port=0,
            hostname="FW01",
            username="unknown",
            session_id=f"SID-{random.randint(100000, 999999)}",
            event_category="network",
            event_outcome="failure",
            process="firewall",
            process_id=random.randint(1000, 9999),
            protocol="ICMP",
            status="blocked",
            severity="Medium",
            country=random.choice(["Russia", "China", "Netherlands"]),
            user_agent="ping",
            http_method="-",
            url="-",
            service="icmp",
            action="blocked",
            log_source="Firewall",
            bytes_sent=random.randint(32, 128),
            bytes_received=random.randint(32, 128),
            asset_criticality=random.choice(["Medium", "High"]),
            message="ICMP request detected",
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

    normal_events = generate_normal_events(event_number, base_time)
    events.extend(normal_events)
    event_number += len(normal_events)

    failed_login_events = generate_failed_login_burst(event_number, base_time)
    events.extend(failed_login_events)
    event_number += len(failed_login_events)

    connection_events = generate_connection_attempts(event_number, base_time)
    events.extend(connection_events)
    event_number += len(connection_events)

    http_events = generate_suspicious_http_requests(event_number, base_time)
    events.extend(http_events)
    event_number += len(http_events)

    suspicious_login_events = generate_suspicious_login_events(event_number, base_time)
    events.extend(suspicious_login_events)
    event_number += len(suspicious_login_events)

    icmp_events = generate_icmp_requests(event_number, base_time)
    events.extend(icmp_events)

    random.shuffle(events)
    save_events_to_csv(events)

    print(f"[+] {len(events)} events generated successfully.")
    print(f"[+] Output file: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
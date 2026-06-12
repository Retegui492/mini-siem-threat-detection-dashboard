import pandas as pd


SUSPICIOUS_COUNTRIES = ["Russia", "China", "Netherlands"]


def add_alert_metadata(
    alerts: pd.DataFrame,
    alert_type: str,
    alert_description: str,
    risk_score: int,
    mitre_technique: str,
) -> pd.DataFrame:
    alerts = alerts.copy()

    alerts["alert_type"] = alert_type
    alerts["alert_description"] = alert_description
    alerts["risk_score"] = risk_score
    alerts["mitre_technique"] = mitre_technique

    return alerts


def filter_by_sliding_window(
    group: pd.DataFrame,
    time_column: str,
    window_seconds: int,
    threshold: int,
) -> pd.DataFrame:
    group = group.sort_values(time_column).copy()
    suspicious_indexes = set()

    timestamps = group[time_column].tolist()
    indexes = group.index.tolist()

    for i in range(len(timestamps)):
        start_time = timestamps[i]
        end_time = start_time + pd.Timedelta(seconds=window_seconds)

        window_indexes = [
            indexes[j]
            for j in range(i, len(timestamps))
            if timestamps[j] <= end_time
        ]

        if len(window_indexes) >= threshold:
            suspicious_indexes.update(window_indexes)

    return group.loc[list(suspicious_indexes)]


def detect_brute_force(df: pd.DataFrame) -> pd.DataFrame:
    failed_logins = df[
        (df["event_category"] == "authentication")
        & (df["event_outcome"] == "failure")
        & (df["status"] == "failed")
        & (df["protocol"] == "SSH")
    ].copy()

    alerts = []

    for _, group in failed_logins.groupby(["source_ip", "username"]):
        suspicious = filter_by_sliding_window(
            group=group,
            time_column="timestamp",
            window_seconds=60,
            threshold=5,
        )

        if not suspicious.empty:
            alerts.append(suspicious)

    if not alerts:
        return pd.DataFrame(columns=df.columns)

    alerts_df = pd.concat(alerts, ignore_index=True)

    return add_alert_metadata(
        alerts_df,
        "Brute Force",
        "Five or more failed SSH login attempts from the same IP and username within 60 seconds",
        90,
        "T1110 - Brute Force",
    )


def detect_port_scan(df: pd.DataFrame) -> pd.DataFrame:
    network_events = df[
        (df["protocol"] == "TCP")
        & (df["status"].isin(["blocked", "failed"]))
    ].copy()

    alerts = []

    for _, group in network_events.groupby(["source_ip", "destination_ip"]):
        group = group.sort_values("timestamp").copy()

        for i in range(len(group)):
            start_time = group.iloc[i]["timestamp"]
            end_time = start_time + pd.Timedelta(seconds=60)

            window = group[
                (group["timestamp"] >= start_time)
                & (group["timestamp"] <= end_time)
            ]

            if window["destination_port"].nunique() >= 8:
                alerts.append(window)

    if not alerts:
        return pd.DataFrame(columns=df.columns)

    alerts_df = pd.concat(alerts, ignore_index=True).drop_duplicates(subset=["event_id"])

    return add_alert_metadata(
        alerts_df,
        "Port Scan",
        "Eight or more different destination ports accessed from the same IP within 60 seconds",
        80,
        "T1046 - Network Service Discovery",
    )


def detect_icmp_sweep(df: pd.DataFrame) -> pd.DataFrame:
    icmp_events = df[
        (df["protocol"] == "ICMP")
        & (df["status"] == "blocked")
    ].copy()

    alerts = []

    for _, group in icmp_events.groupby("source_ip"):
        suspicious = filter_by_sliding_window(
            group=group,
            time_column="timestamp",
            window_seconds=30,
            threshold=10,
        )

        if not suspicious.empty:
            alerts.append(suspicious)

    if not alerts:
        return pd.DataFrame(columns=df.columns)

    alerts_df = pd.concat(alerts, ignore_index=True)

    return add_alert_metadata(
        alerts_df,
        "ICMP Sweep",
        "Ten or more ICMP requests from the same source IP within 30 seconds",
        70,
        "T1018 - Remote System Discovery",
    )


def detect_suspicious_login(df: pd.DataFrame) -> pd.DataFrame:
    alerts = df[
        (df["event_category"] == "authentication")
        & (df["username"].isin(["admin", "root"]))
        & (df["country"].isin(SUSPICIOUS_COUNTRIES))
    ].copy()

    return add_alert_metadata(
        alerts,
        "Suspicious Login",
        "Administrative login attempt from a suspicious country",
        85,
        "T1078 - Valid Accounts",
    )


def detect_suspicious_http(df: pd.DataFrame) -> pd.DataFrame:
    suspicious_paths = ["/admin", "/wp-login.php", "/.env", "/login"]

    alerts = df[
        (df["event_category"] == "web")
        & (df["url"].isin(suspicious_paths))
        & (df["status"].isin(["failed", "blocked"]))
    ].copy()

    return add_alert_metadata(
        alerts,
        "Suspicious HTTP Request",
        "Suspicious web request targeting sensitive paths",
        75,
        "T1190 - Exploit Public-Facing Application",
    )


def run_detection_rules(df: pd.DataFrame) -> pd.DataFrame:
    alert_frames = [
        detect_brute_force(df),
        detect_port_scan(df),
        detect_icmp_sweep(df),
        detect_suspicious_login(df),
        detect_suspicious_http(df),
    ]

    alerts = pd.concat(alert_frames, ignore_index=True)

    alerts = alerts.drop_duplicates(subset=["event_id", "alert_type"])

    return alerts
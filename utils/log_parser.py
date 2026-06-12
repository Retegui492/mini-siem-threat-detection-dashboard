import pandas as pd


REQUIRED_COLUMNS = [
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


def load_logs(file_path: str) -> pd.DataFrame:
    """
    Loads the CSV file, validates its structure and prepares data types.
    """

    df = pd.read_csv(file_path)

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    df["timestamp"] = pd.to_datetime(df["timestamp"])

    numeric_columns = [
        "source_port",
        "destination_port",
        "process_id",
        "bytes_sent",
        "bytes_received",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    return df
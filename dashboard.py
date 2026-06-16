import streamlit as st
import plotly.express as px

from utils.log_parser import load_logs
from rules.detection_rules import run_detection_rules


st.set_page_config(
    page_title="Mini SIEM Dashboard",
    page_icon="🛡️",
    layout="wide",
)


def main():
    st.title("🛡️ Mini SIEM – Behavioral Threat Detection Dashboard")
    st.caption(
        "SIEM-style dashboard for log analysis, behavioral detection, "
        "MITRE ATT&CK mapping and alert triage."
    )

    df = load_logs("data/sample_logs.csv")
    alerts = run_detection_rules(df)

    st.sidebar.header("🔎 Filters")

    alert_types = st.sidebar.multiselect(
        "Alert Type",
        options=sorted(alerts["alert_type"].unique()),
        default=sorted(alerts["alert_type"].unique()),
    )

    countries = st.sidebar.multiselect(
        "Country",
        options=sorted(alerts["country"].unique()),
        default=sorted(alerts["country"].unique()),
    )

    severities = st.sidebar.multiselect(
        "Severity",
        options=sorted(alerts["severity"].unique()),
        default=sorted(alerts["severity"].unique()),
    )

    protocols = st.sidebar.multiselect(
        "Protocol",
        options=sorted(alerts["protocol"].unique()),
        default=sorted(alerts["protocol"].unique()),
    )

    search_ip = st.sidebar.text_input("Search Source IP")

    filtered_alerts = alerts[
        (alerts["alert_type"].isin(alert_types))
        & (alerts["country"].isin(countries))
        & (alerts["severity"].isin(severities))
        & (alerts["protocol"].isin(protocols))
    ]

    if search_ip:
        filtered_alerts = filtered_alerts[
            filtered_alerts["source_ip"].str.contains(search_ip, case=False, na=False)
        ]

    total_logs = len(df)
    total_alerts = len(filtered_alerts)
    high_risk_alerts = len(filtered_alerts[filtered_alerts["risk_score"] >= 80])
    unique_ips = filtered_alerts["source_ip"].nunique()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Logs", total_logs)
    col2.metric("Filtered Alerts", total_alerts)
    col3.metric("High Risk Alerts", high_risk_alerts)
    col4.metric("Unique Source IPs", unique_ips)

    st.divider()

    col5, col6 = st.columns(2)

    with col5:
        st.subheader("🚨 Alerts by Type")
        alert_type_counts = filtered_alerts["alert_type"].value_counts().reset_index()
        alert_type_counts.columns = ["alert_type", "count"]

        fig_alerts = px.pie(
            alert_type_counts,
            names="alert_type",
            values="count",
            title="Alert Distribution by Type",
            hole=0.35,
        )

        st.plotly_chart(fig_alerts, use_container_width=True)

    with col6:
        st.subheader("🎯 MITRE ATT&CK Techniques")
        mitre_counts = filtered_alerts["mitre_technique"].value_counts().reset_index()
        mitre_counts.columns = ["mitre_technique", "count"]

        fig_mitre = px.bar(
            mitre_counts,
            x="count",
            y="mitre_technique",
            orientation="h",
            title="Detected Techniques",
        )

        st.plotly_chart(fig_mitre, use_container_width=True)

    st.divider()

    col7, col8 = st.columns(2)

    with col7:
        st.subheader("🌍 Alerts by Country")
        country_counts = filtered_alerts["country"].value_counts().reset_index()
        country_counts.columns = ["country", "count"]

        fig_country = px.bar(
            country_counts,
            x="country",
            y="count",
            title="Alert Origin by Country",
        )

        st.plotly_chart(fig_country, use_container_width=True)

    with col8:
        st.subheader("🌐 Top Source IPs")
        top_ips = filtered_alerts["source_ip"].value_counts().head(10).reset_index()
        top_ips.columns = ["source_ip", "count"]

        fig_ips = px.bar(
            top_ips,
            x="count",
            y="source_ip",
            orientation="h",
            title="Top 10 Source IPs",
        )

        st.plotly_chart(fig_ips, use_container_width=True)

    st.divider()

    st.subheader("⏰ Incident Timeline by Alert Type")

    timeline = (
        filtered_alerts
        .groupby([filtered_alerts["timestamp"].dt.floor("10min"), "alert_type"])
        .size()
        .reset_index(name="count")
    )

    timeline = timeline.rename(columns={"timestamp": "time_window"})

    fig_timeline = px.line(
        timeline,
        x="time_window",
        y="count",
        color="alert_type",
        title="Alerts Over Time",
        markers=True,
    )

    st.plotly_chart(fig_timeline, use_container_width=True)

    st.divider()

    st.download_button(
        label="⬇️ Download Filtered Alerts (CSV)",
        data=filtered_alerts.to_csv(index=False).encode("utf-8"),
        file_name="filtered_alerts.csv",
        mime="text/csv",
    )

    st.subheader("📁 Alert History")

    st.dataframe(
        filtered_alerts[
            [
                "event_id",
                "timestamp",
                "alert_type",
                "alert_description",
                "risk_score",
                "severity",
                "source_ip",
                "source_port",
                "destination_ip",
                "destination_port",
                "hostname",
                "username",
                "protocol",
                "process",
                "country",
                "mitre_technique",
                "asset_criticality",
                "message",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )


if __name__ == "__main__":
    main()
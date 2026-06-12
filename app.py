from utils.log_parser import load_logs
from rules.detection_rules import run_detection_rules


def main():
    # Carrega todos os logs
    df = load_logs("data/sample_logs.csv")

    # Executa as regras de detecção
    alerts = run_detection_rules(df)

    print("\nResumo dos tipos de alerta:\n")
    print(alerts["alert_type"].value_counts())
    print("=" * 60)
    print("MINI SOC - THREAT DETECTION TEST")
    print("=" * 60)

    print("\nResumo dos alertas por severidade:")
    print(alerts["severity"].value_counts())

    print("\nResumo por MITRE ATT&CK:")
    print(alerts["mitre_technique"].value_counts())

    print(f"\nTotal de logs carregados: {len(df)}")
    print(f"Total de alertas detectados: {len(alerts)}")

    print("\nPrimeiros 10 alertas detectados:\n")

    print(
        alerts[
            [
                "event_id",
                "timestamp",
                "alert_type",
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
                "message",
            ]
        ].head(10)
    )


if __name__ == "__main__":
    main()
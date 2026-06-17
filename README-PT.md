# 🛡️ Mini SIEM – Dashboard de Detecção Comportamental de Ameaças

## 🌐 Demonstração Online

Acesse a aplicação publicada:

https://mini-siem-dashboard.streamlit.app

🇺🇸 English version: [README.md](README.md)

---

## 📖 Visão Geral

O **Mini SIEM** é uma simulação de uma plataforma **Security Information and Event Management (SIEM)** desenvolvida em **Python** para estudos de **Blue Team**, treinamento em cibersegurança e construção de portfólio.

O projeto gera logs de segurança realistas, realiza parsing e normalização dos eventos, aplica **regras de detecção comportamental utilizando correlação por janela deslizante (Sliding Window)**, relaciona as detecções ao **framework MITRE ATT&CK** e apresenta os resultados em um dashboard interativo desenvolvido com **Streamlit**.

O objetivo é simular como uma plataforma SIEM moderna identifica atividades suspeitas e auxilia analistas de SOC durante investigações de incidentes.

---

## 🚀 Funcionalidades

* 📄 Geração de logs de segurança
* 🔍 Parsing e normalização dos logs
* 🧠 Engine de detecção comportamental
* 🚨 Detecção de Brute Force
* 🌐 Detecção de Port Scan
* 📡 Detecção de ICMP Sweep
* 🔐 Detecção de Login Suspeito
* 🌍 Detecção de Requisições HTTP Suspeitas
* 🎯 Mapeamento para o framework MITRE ATT&CK
* 📊 Dashboard interativo desenvolvido com Streamlit
* 📁 Exportação dos alertas filtrados em CSV
* 🔎 Filtros dinâmicos por:

  * Tipo de alerta
  * País
  * Severidade
  * Protocolo
  * IP de origem

---

## 🏗️ Arquitetura

```text
generate_logs.py
        │
        ▼
sample_logs.csv
        │
        ▼
log_parser.py
        │
        ▼
Engine de Detecção Comportamental
        │
        ├── Brute Force
        ├── Port Scan
        ├── ICMP Sweep
        ├── Login Suspeito
        └── Requisição HTTP Suspeita
        │
        ▼
Dashboard Interativo em Streamlit
```

---

## 🛠️ Tecnologias Utilizadas

* Python
* Pandas
* Streamlit
* Plotly

---

## 📂 Estrutura do Projeto

```text
mini-siem/
│
├── app.py
├── dashboard.py
├── generate_logs.py
│
├── data/
│   └── sample_logs.csv
│
├── rules/
│   └── detection_rules.py
│
├── utils/
│   └── log_parser.py
│
├── screenshots/
│
├── README.md
└── README-PT.md
```

---

## 🚨 Regras de Detecção

Atualmente o projeto é capaz de detectar os seguintes comportamentos suspeitos:

* Brute Force (Correlação por Janela Deslizante)
* Port Scan
* ICMP Sweep
* Login Suspeito
* Requisição HTTP Suspeita

Em vez de depender de rótulos pré-definidos informando que um evento é um ataque, as detecções são realizadas por meio da análise de padrões comportamentais presentes nos logs gerados.

---

## 🎯 Cobertura MITRE ATT&CK

| Técnica | Descrição                                    |
| ------- | -------------------------------------------- |
| T1110   | Brute Force                                  |
| T1046   | Descoberta de Serviços de Rede               |
| T1018   | Descoberta de Sistemas Remotos               |
| T1078   | Contas Válidas                               |
| T1190   | Exploração de Aplicações Expostas à Internet |

---

## 📊 Recursos do Dashboard

O dashboard interativo fornece:

* Métricas executivas
* Distribuição dos alertas
* Visualização das técnicas MITRE ATT&CK
* Análise por país de origem
* Ranking dos principais IPs atacantes
* Linha do tempo dos incidentes
* Tabela interativa de alertas
* Exportação dos alertas filtrados em CSV

---


## 🔮 Melhorias Futuras

Entre as funcionalidades planejadas para versões futuras estão:

* Ingestão de logs em tempo real
* Monitoramento em tempo real
* Integração com um Mini EDR
* Enriquecimento com Threat Intelligence
* Visualização GeoIP
* Automação via SOAR
* Envio de alertas por e-mail
* Correlação com Indicadores de Comprometimento (IOCs)

---

## 👨‍💻 Autor

Desenvolvido por **Jhonatan Ribeiro** para fins educacionais e construção de portfólio na área de Cibersegurança.

# AI-Powered Cyber Defense Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agents-orange)](https://python.langchain.com/docs/langgraph)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

An advanced, AI-driven Security Operations Center (SOC) Analyst platform that leverages **LangGraph**, **Large Language Models (LLMs)**, and **Model Context Protocol (MCP)** to automate threat correlation, streamline incident response, and enforce Human-in-the-Loop (HITL) workflows.

This platform bridges the gap between raw security telemetry and actionable intelligence by autonomously ingesting logs, detecting anomalies, enriching indicators via threat intelligence feeds, and generating professional incident reports.

---

## 🚀 Key Features

- **Automated Event Correlation:** Parses and normalizes heterogeneous Linux security logs (SSH, Apache, Bash) to reconstruct chronological attack timelines.
- **Threat Enrichment via MCP:** Integrates with a custom Model Context Protocol (MCP) server to dynamically enrich indicators of compromise (IOCs) using MITRE ATT&CK, NVD CVE databases, and AbuseIPDB.
- **Agentic SOC Workflows:** Built on LangGraph, the system orchestrates specialized AI agents (`Ingest`, `Detect`, `Threat Intel`, `Classify`, `Response`, `Report`) that collaborate to analyze incidents.
- **Human-in-the-Loop (HITL):** Enforces analyst approval before executing automated response actions, ensuring accountability and preventing rogue automated responses.
- **Professional Reporting:** Automatically generates high-quality, MITRE-mapped incident investigation reports in LaTeX format for executive and tactical review.
- **Stateful Checkpointing:** Maintains persistent incident history and audit logging using LangGraph state checkpointing.

---

## 🏗️ Architecture

The platform uses a microservice-inspired, agentic architecture powered by LangGraph:

1. **Ingestion Node (`ingest.py`):** Normalizes raw log data (SSH auth failures, Apache web requests, Bash history).
2. **Detection Node (`detect.py`):** Classifies shell commands and identifies suspicious patterns.
3. **Threat Intel Node (`threat_intel.py`):** Reaches out to external APIs (via MCP) to assign risk scores to IPs and CVEs.
4. **Classification Node (`classify.py`):** Maps the correlated timeline to the MITRE ATT&CK framework (e.g., T1110.001 Password Guessing, T1595 Active Scanning).
5. **Response Node (`response.py`):** Recommends tactical mitigations (e.g., Fail2Ban configuration, credential rotation).
6. **Report Node (`report.py`):** Generates structured incident narratives and actionable artifacts.
7. **Approval Node (`approval.py`):** Halts execution to wait for a human analyst's authorization before closure or active response.

---

## 🛠️ Technologies Used

- **Core Logic:** Python, LangGraph, LangChain, Pydantic
- **Threat Intelligence:** Model Context Protocol (MCP), MITRE ATT&CK, NVD CVE, AbuseIPDB
- **Data Engineering:** Custom log ingestion pipelines (Apache, SSH, Bash parsers)
- **Deployment & Infra (Planned):** Docker, AWS (ECS Fargate, ALB, PostgreSQL)
- **Reporting:** LaTeX, Markdown

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.11+
- OpenAI API Key (or compatible LLM provider)

### Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/vky6366/AI-Cyber-Defense-Platform.git
   cd AI-Cyber-Defense-Platform
   ```

2. **Create a virtual environment and install dependencies:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows use: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables:**
   Create a `.env` file in the root directory and add your API keys:
   ```env
   OPENAI_API_KEY="sk-your-api-key"
   # Add other required API keys (e.g., AbuseIPDB) here
   ```

4. **Run the AI SOC Platform:**
   ```bash
   python main.py
   ```

---

## 📊 Example Workflow

1. **Simulated Attack:** An attacker initiates a Hydra SSH brute force against a server, followed by web enumeration (`/.git/HEAD`).
2. **Ingestion:** The platform ingests the `journalctl` and `access.log` files.
3. **Correlation & Analysis:** The LangGraph agents detect the rapid sequential failures, recognize the successful dictionary match, and identify the post-compromise reconnaissance.
4. **Reporting:** The system flags the incident as **HIGH** severity and generates an analyst-ready report detailing the exact MITRE techniques (T1110.001, T1595) and remediation steps.

---

## 👨‍💻 Author

**Vishwakalyan Patil**  
Cybersecurity Analyst & AI Engineer  
[GitHub Profile](https://github.com/vky6366)

---

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

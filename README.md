# CyberGuard — AI-Assisted Log Anomaly Detector & Incident Triage Dashboard

CyberGuard is a local AI-assisted network log anomaly detection and incident triage dashboard built using machine learning, rule-based detection and Generative AI. It helps analyze network traffic, identify suspicious activity, prioritize alerts and manage security incidents through a web-based dashboard.

## Project Overview

CyberGuard combines machine learning predictions, rule-based detection and local Generative AI to support network threat detection and incident investigation.

The system processes network traffic data, identifies potential anomalies, assigns alert priorities and provides an incident management interface for reviewing and tracking security events.

## Features

- Network traffic anomaly detection using Random Forest.
- Rule-based detection to complement machine learning predictions.
- Combined detection and alert generation.
- Alert severity classification and priority scoring.
- Incident creation, editing and status management.
- Investigation notes and incident history.
- AI-assisted incident analysis using Ollama.
- Dashboard search, filtering and priority sorting.
- Incident aging, SLA monitoring and escalation support.
- CSV and PDF report downloads.
- Input validation and CSRF protection.
- SQLite-based incident management.

## System Architecture

1. Dataset Processing
2. Data Cleaning and Feature Selection
3. Machine Learning Detection
4. Rule-Based Detection
5. Combined Detection and Alert Generation
6. Alert Classification and Prioritization
7. AI-Assisted Incident Analysis
8. Incident Management Dashboard
9. Reporting and Export

## Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Web Framework | Flask |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Database | SQLite |
| Generative AI | Ollama, Llama 3.2 |
| Frontend | HTML, CSS, JavaScript |
| Security | Flask-WTF CSRF, IP validation |
| Dataset | CIC-IDS2017 |

## Detection Methodology

### 1. Data Preprocessing

Network traffic data is cleaned and prepared for model training and evaluation. The preprocessing workflow includes handling missing values, duplicate records, infinite values and feature selection.

### 2. Machine Learning

A Random Forest classifier is used to analyze network traffic features and identify potential attack activity.

### 3. Rule-Based Detection

Rule-based conditions supplement the machine learning model to identify suspicious traffic patterns.

### 4. Combined Detection

Machine learning predictions and rule-based detection are combined to generate alerts for further investigation.

### 5. Incident Triage

Alerts are classified and prioritized using severity levels, priority scores and supporting detection evidence.

### 6. Generative AI Analysis

Ollama with Llama 3.2 is used to generate AI-assisted incident analysis, helping interpret alerts and suggesting investigation actions.

## Model Evaluation

The project uses the CIC-IDS2017 dataset.

### Combined Detection Results

| Metric | Value |
|---|---:|
| Total test records | 417,272 |
| True Positives | 1,959 |
| True Negatives | 407,582 |
| False Positives | 7,511 |
| False Negatives | 220 |
| Attack Recall | ~90% |
| Attack Precision | ~21% |

The combined detection approach prioritizes identifying a larger proportion of attack samples, resulting in higher recall but also generating false positives.

These results highlight the trade-off between attack detection and false alert generation.

## Dashboard

The dashboard provides a centralized interface for monitoring alerts and managing incidents.

### Dashboard Capabilities

- Alert overview and statistics.
- Search and filtering.
- Priority-based sorting.
- Severity classification.
- Incident investigation and management.
- AI-assisted analysis.
- Investigation history.
- CSV and PDF exports.

## Security Measures

- CSRF protection for form submissions.
- Parameterized SQL queries.
- Input validation.
- IP address validation.
- CSV formula injection mitigation.
- Environment-based secret key configuration.
- Local AI processing using Ollama.

## Project Structure

    AI_Log_Anomaly_Detector/
    |
    |-- dashboard/
    |   |-- app.py
    |   |-- templates/
    |   |-- static/
    |
    |-- src/
    |   |-- genai_analysis.py
    |   |-- model_evaluation.py
    |
    |-- data/
    |   |-- incident_management.db
    |
    |-- reports/
    |   |-- incident_triage_results.csv
    |
    |-- README.md

## Installation and Execution

### Prerequisites

- Python
- Git
- Ollama

### 1. Clone the repository

    git clone https://github.com/your-username/AI_Log_Anomaly_Detector.git

### 2. Navigate to the project

    cd AI_Log_Anomaly_Detector

### 3. Create a virtual environment

    python -m venv venv

### 4. Activate the virtual environment

Windows:

    venv\Scripts\activate

### 5. Install dependencies

    pip install -r requirements.txt

### 6. Configure the secret key

Set the SECRET_KEY environment variable before launching the application.

### 7. Start Ollama

Ensure Ollama is installed and the Llama 3.2 model is available.

    ollama pull llama3.2

### 8. Run the dashboard

    python dashboard\app.py

### 9. Open the dashboard

    http://127.0.0.1:5000

## Limitations

- Detection performance depends on dataset quality and selected features.
- False positives remain a challenge.
- Dataset-based evaluation does not guarantee performance on live network traffic.
- Generative AI outputs may be inaccurate and require human verification.
- The application is a prototype and has not undergone a professional security audit.
- The dashboard is intended for local project demonstration and experimentation.

## Future Improvements

- Real-time network log ingestion.
- Advanced false-positive reduction.
- Additional machine learning models.
- Improved threat intelligence integration.
- Enhanced incident correlation.
- Deployment using a production-grade web server.
- Authentication and role-based access control.

## Disclaimer

CyberGuard is an academic and experimental project developed for learning, research and demonstration purposes. It is not a replacement for professional security monitoring systems.

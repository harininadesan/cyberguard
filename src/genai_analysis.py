
import requests
import pandas as pd
import json

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL_NAME = "llama3.2:latest"

TRIAGE_FILE = "reports/incident_triage_results.csv"
OUTPUT_FILE = "reports/genai_analysis_results.csv"


def generate_ai_analysis(incident_details):

    prompt = f"""
You are an experienced and careful Security Operations Center (SOC) analyst.

Your task is to analyse one network security detection record and provide
an evidence-based incident assessment.

INCIDENT DATA:
{json.dumps(incident_details, indent=2, default=str)}

Use exactly these five sections:

1. Simple Explanation

- Explain the detection in clear, beginner-friendly language.
- Describe what the security system detected.
- Distinguish a machine learning prediction from a confirmed security incident.
- Do not automatically classify an alert as a successful attack.

2. Possible Security Concern

- Explain only the security concern supported by the Detection Evidence field.
- Do not infer a web server, exploit, malware or attack type from the Capture filename.
- Do not assume that the analyst has access to a web server, endpoint or system.
- Recommend examining the supplied network capture and available security logs first.
- Do not recommend configuration changes or remediation without supporting evidence.
- Do not interpret the word WebAttacks in a filename as proof of a web attack.
- Explain why the detection may represent suspicious activity.
- Consider the possibility of a false positive.
- State what additional evidence would be needed to confirm an attack.

3. Supporting Evidence

- Identify the exact supplied detection evidence.
- Explain how the evidence supports or limits the assessment.
- Distinguish observed information from assumptions.
- Explicitly mention important missing information.
- Never invent evidence.
- Quote the supplied Detection Evidence accurately.
- Explain the RF Prediction, Attack Probability, Rule Match and Alert Category separately when available.
- Mention the Priority Score as a triage ranking value when relevant.
- Never describe an unobserved event as confirmed evidence.

4. Recommended Investigation Steps

Provide exactly three numbered defensive investigation steps.

Each step must:
- Be practical and relevant to the supplied evidence.
- Explain what a SOC analyst should examine.
- Help verify whether the alert represents a genuine threat.
- Avoid claiming that an investigation has already occurred.

5. Suggested Severity

- Recommend Low, Medium, or High.
- Explain the reasoning behind your recommendation.
- Consider the available evidence and uncertainty.
- Distinguish your recommendation from the system-assigned severity.
- Do not treat Priority Score as attack confidence.
- If evidence is insufficient, clearly explain why.

STRICT SECURITY AND ACCURACY RULES:

- Use only information supplied in the incident record.
- Never invent IP addresses, users, malware, exploits or network events.
- An ATTACK prediction does not prove an attack occurred.
- Attack Probability is a model estimate, not guaranteed confidence.
- Priority Score is a triage ranking value, not attack probability.
- A destination port alone does not establish malicious activity.
- A rule match does not independently prove an attack.
- Consider possible false positives.
- Never claim an investigation or remediation has been completed.
- Clearly communicate uncertainty and missing evidence.
- Do not provide offensive instructions or exploit procedures.
- Keep the response concise and technically accurate.
- Complete all five sections.
- Do not add an introduction or conclusion outside these sections.
"""

    try:

        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL_NAME,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_predict": 700,
                    "num_ctx": 2048,
                    "temperature": 0.1
                }
            },
            timeout=(10, 600)
        )

        response.raise_for_status()

        result = response.json()

        analysis = result.get("response", "").strip()

        if not analysis:
            return "Error: Ollama returned an empty analysis."

        return analysis

    except requests.exceptions.Timeout:
        return "Error: Ollama took too long to respond."

    except requests.exceptions.ConnectionError:
        return "Error: Cannot connect to Ollama."

    except requests.exceptions.RequestException as error:
        return f"Error communicating with Ollama: {error}"


def get_top_incidents():

    df = pd.read_csv(TRIAGE_FILE)

    required_columns = [
        "Capture",
        "Destination Port",
        "RF_Prediction",
        "RF_Attack_Probability",
        "Rule_Match",
        "Alert_Category",
        "Detection_Evidence",
        "Severity",
        "Priority_Score",
        "Triage_Reason",
        "Recommended_Action"
    ]

    missing_columns = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    high_incidents = df[
        df["Severity"].astype(str).str.upper() == "HIGH"
    ].copy()

    if high_incidents.empty:
        return high_incidents

    high_incidents = high_incidents.sort_values(
        by="Priority_Score",
        ascending=False
    )

    return high_incidents.head(5)


def prepare_incident_details(incident):

    return {
        "Capture": incident["Capture"],
        "Destination Port": int(incident["Destination Port"]),
        "Random Forest Prediction": incident["RF_Prediction"],
        "Attack Probability": float(incident["RF_Attack_Probability"]),
        "Rule Match": incident["Rule_Match"],
        "Alert Category": incident["Alert_Category"],
        "Detection Evidence": incident["Detection_Evidence"],
        "System Assigned Severity": incident["Severity"],
        "Priority Score": int(incident["Priority_Score"]),
        "Triage Reason": incident["Triage_Reason"],
        "Recommended Action": incident["Recommended_Action"]
    }


def analyse_multiple_incidents():

    incidents = get_top_incidents()

    if incidents.empty:
        print("No HIGH-priority incidents found.")
        return

    results = []

    print(f"Found {len(incidents)} HIGH-priority alerts.\n")

    for index, (_, incident) in enumerate(
        incidents.iterrows(),
        start=1
    ):

        print(f"Analysing alert {index} of {len(incidents)}...")

        incident_details = prepare_incident_details(incident)

        analysis = generate_ai_analysis(incident_details)

        results.append({
            "Alert_ID": index,
            "Capture": incident["Capture"],
            "Destination_Port": incident["Destination Port"],
            "RF_Prediction": incident["RF_Prediction"],
            "Attack_Probability": float(
                incident["RF_Attack_Probability"]
            ),
            "Assigned_Severity": incident["Severity"],
            "Priority_Score": int(incident["Priority_Score"]),
            "AI_Analysis": analysis
        })

    results_df = pd.DataFrame(results)

    results_df.to_csv(OUTPUT_FILE, index=False)

    print("\nMULTIPLE INCIDENT ANALYSIS COMPLETED")
    print("====================================")
    print(f"Alerts analysed: {len(results_df)}")
    print(f"Report saved to: {OUTPUT_FILE}")


if __name__ == "__main__":

    print("Starting multiple incident AI analysis...\n")

    analyse_multiple_incidents()

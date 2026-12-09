# 🛡️ SentinelAI — Autonomous AI-Powered SOC Platform

**SentinelAI** is an end-to-end, GPU-accelerated Security Operations Center (SOC) platform that combines real-time network intrusion detection (Suricata IDS), supervised & unsupervised machine learning models, a QLoRA fine-tuned Security Analyst LLM, and automated SOAR response capabilities inside a containerized cyber lab.

![SentinelAI Dashboard](docs/dashboard.png)

## 🏗️ System Architecture

Kali Attacker (SQLi, Nmap, Nikto) ➔ OWASP Juice Shop (Victim) ➔ Suricata IDS (eve.json) ➔ GPU AI Engines (XGBoost / MLP / Autoencoder + Fine-Tuned Qwen2.5 LLM) ➔ FastAPI + SOAR ➔ React Real-Time SOC Dashboard

## 🧠 AI & Machine Learning Models (Trained on NVIDIA RTX 4060 8GB)

### 1. Network Intrusion Detection (`ml/detection/`)
Trained on **2.83 million** network flow records from the **CIC-IDS2017** dataset using CUDA acceleration:

| Model Architecture | Task | Accuracy | F1 (Weighted) | Key Advantage |
| :--- | :--- | :---: | :---: | :--- |
| **XGBoost (GPU `hist`)** | Multi-class Attack Classification | **99.90%** | **0.9989** | Ultra-fast tabular inference (`1.00 F1` on DDoS, PortScan, Brute Force) |
| **PyTorch Deep MLP** | Neural Network Classification | **98.43%** | **0.9840** | Captures non-linear feature interactions across 78 flow metrics |
| **PyTorch Autoencoder** | Zero-Day Anomaly Detection | Unsupervised | — | Trained exclusively on `BENIGN` traffic (`MSE Threshold: 0.07998`) to flag unseen threats |

### 2. Autonomous SOC Analyst LLM (`ml/llm/`)
* **Base Model:** `Qwen/Qwen2.5-1.5B-Instruct`
* **Fine-Tuning Technique:** 4-bit NF4 Quantization + LoRA (`r=16, alpha=32`) via HuggingFace `PEFT` & `TRL` (`bf16` precision).
* **Capability:** Converts raw IDS alerts into structured JSON triage reports containing **Severity**, **MITRE ATT&CK Technique ID**, **Threat Analysis**, and **Remediation Playbooks**, while powering an interactive **SOC Copilot** chat interface.

## 🚀 Quickstart

1. **Spin Up the Cyber Lab (Docker):**
   `docker compose up -d --build`

2. **Launch the AI Backend & SOC Dashboard:**
   `source ml/.venv/bin/activate && uvicorn backend.main:app --host 0.0.0.0 --port 8000`
   Open `http://localhost:8000` in your browser.

3. **Simulate Live Attacks:**
   `docker exec attacker curl -s -o /dev/null "http://victim:3000/rest/products/search?q=x%27))%20UNION%20SELECT%201,2,3--"`
   `docker exec attacker nmap -sS victim -p 1-1000`

## 🛠️ Tech Stack
* **AI / ML:** PyTorch, XGBoost, HuggingFace Transformers, PEFT (QLoRA), BitsAndBytes, Scikit-Learn, MLflow
* **Cybersecurity & Lab:** Suricata IDS, Kali Linux, OWASP Juice Shop, MITRE ATT&CK Framework, `iptables` SOAR
* **Backend & Frontend:** FastAPI, Uvicorn, React, TailwindCSS, Docker Compose

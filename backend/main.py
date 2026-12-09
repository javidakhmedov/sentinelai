import os
import json
import asyncio
import subprocess
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from peft import PeftModel

app = FastAPI(title="SentinelAI SOC Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Yollar
BASE_DIR = os.path.expanduser("~/sentinelai")
EVE_LOG_PATH = os.path.join(BASE_DIR, "logs/suricata/eve.json")
LORA_PATH = os.path.join(BASE_DIR, "ml/llm/models/sentinel-qwen-soc")
BASE_MODEL = "Qwen/Qwen2.5-1.5B-Instruct"

# Yaddaşda saxlanan alertlər və bloklanmış IP-lər
alerts_db: List[dict] = []
blocked_ips: set = set()

print("1. Fine-tune olunmus SentinelAI SOC LLM RTX 4060-a yuklenir...")
bnb_config = BitsAndBytesConfig(
    load_in_4bit=True,
    bnb_4bit_quant_type="nf4",
    bnb_4bit_compute_dtype=torch.bfloat16,
)
tokenizer = AutoTokenizer.from_pretrained(LORA_PATH)
base_model = AutoModelForCausalLM.from_pretrained(
    BASE_MODEL,
    quantization_config=bnb_config,
    device_map="auto",
)
soc_llm = PeftModel.from_pretrained(base_model, LORA_PATH)
soc_llm.eval()
print("2. SentinelAI LLM hazirdir!")

def analyze_alert_with_llm(alert_text: str) -> dict:
    messages = [
        {
            "role": "system",
            "content": "Sən peşəkar SOC Analitikisən. Verilən təhlükəsizlik alertini analiz et və yalnız JSON formatında severity, mitre_id, mitre_name, analysis və remediation sahələrini qaytar."
        },
        {"role": "user", "content": alert_text}
    ]
    prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(prompt, return_tensors="pt").to("cuda")

    with torch.no_grad():
        outputs = soc_llm.generate(
            **inputs,
            max_new_tokens=220,
            temperature=0.1,
            do_sample=False,
            pad_token_id=tokenizer.eos_token_id
        )
    response_text = tokenizer.decode(outputs[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()
    try:
        start = response_text.find("{")
        end = response_text.rfind("}") + 1
        return json.loads(response_text[start:end])
    except Exception:
        return {
            "severity": "High",
            "mitre_id": "T1190",
            "mitre_name": "Suspicious Network Activity",
            "analysis": response_text,
            "remediation": "Mənbə IP-ni izləyin və lazım gələrsə firewall-da bloklayın."
        }

async def tail_suricata_logs():
    """Suricata eve.json faylini real vaxtda oxuyub AI ile analiz edir"""
    while not os.path.exists(EVE_LOG_PATH):
        await asyncio.sleep(2)

    with open(EVE_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        # Mövcud son 5 alerti oxuyaq ki, dashboard boş başlamasın
        lines = f.readlines()
        recent_alerts = [l for l in lines if '"event_type":"alert"' in l][-5:]
        for line in recent_alerts:
            await process_eve_line(line)

        # İndi yeni gələn sətirləri canlı izləyək
        while True:
            line = f.readline()
            if not line:
                await asyncio.sleep(0.5)
                continue
            if '"event_type":"alert"' in line:
                await process_eve_line(line)

async def process_eve_line(line: str):
    try:
        data = json.loads(line)
        sig = data.get("alert", {}).get("signature", "Unknown Alert")
        src_ip = data.get("src_ip", "0.0.0.0")
        dst_ip = data.get("dest_ip", "0.0.0.0")
        dst_port = data.get("dest_port", "")
        uri = data.get("http", {}).get("url", "")
        ua = data.get("http", {}).get("http_user_agent", "")

        raw_summary = f"Suricata Alert: {sig} | Src: {src_ip} -> Dst: {dst_ip}:{dst_port}"
        if uri:
            raw_summary += f" | URI: {uri}"
        if ua:
            raw_summary += f" | User-Agent: {ua}"

        # GPU-da LLM analizini ayrıca thread-də işlədirik ki, API donmasın
        ai_result = await asyncio.to_thread(analyze_alert_with_llm, raw_summary)

        alert_record = {
            "id": len(alerts_db) + 1,
            "timestamp": data.get("timestamp", datetime.utcnow().isoformat()),
            "signature": sig,
            "src_ip": src_ip,
            "dst_ip": f"{dst_ip}:{dst_port}" if dst_port else dst_ip,
            "raw_log": raw_summary,
            "ai": ai_result,
            "blocked": src_ip in blocked_ips
        }
        alerts_db.insert(0, alert_record)
        if len(alerts_db) > 100:
            alerts_db.pop()
    except Exception as e:
        print(f"Log parse xetasi: {e}")

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(tail_suricata_logs())

class ChatRequest(BaseModel):
    question: str
    alert_context: Optional[str] = ""

class BlockRequest(BaseModel):
    ip: str

@app.get("/")
def serve_dashboard():
    return FileResponse(os.path.join(BASE_DIR, "frontend/index.html"))

@app.get("/api/stats")
def get_stats():
    severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "False Positive": 0}
    mitre_counts = {}
    for a in alerts_db:
        sev = a["ai"].get("severity", "Medium")
        severities[sev] = severities.get(sev, 0) + 1
        mid = a["ai"].get("mitre_id", "None")
        if mid and mid != "None":
            mitre_counts[mid] = mitre_counts.get(mid, 0) + 1

    return {
        "total_alerts": len(alerts_db),
        "blocked_count": len(blocked_ips),
        "blocked_ips": list(blocked_ips),
        "severities": severities,
        "mitre": mitre_counts,
        "models": {
            "detection_xgb": "99.90% Acc (CIC-IDS2017)",
            "detection_mlp": "98.43% Acc (PyTorch CUDA)",
            "zero_day_ae": "Threshold 0.07998",
            "soc_llm": "Qwen2.5-1.5B-QLoRA (RTX 4060)"
        }
    }

@app.get("/api/alerts")
def get_alerts():
    return alerts_db

@app.post("/api/soar/block")
def block_ip(req: BlockRequest):
    ip = req.ip.strip()
    blocked_ips.add(ip)
    for a in alerts_db:
        if a["src_ip"] == ip:
            a["blocked"] = True
    # Real Docker victim konteynerində iptables qaydası tətbiq etməyə çalışırıq (SOAR)
    try:
        subprocess.run(
            ["docker", "exec", "victim", "sh", "-c", f"iptables -A INPUT -s {ip} -j DROP 2>/dev/null || true"],
            timeout=3
        )
    except Exception:
        pass
    return {"status": "blocked", "ip": ip, "message": f"{ip} SOAR Playbook ilə bloklandı."}

@app.post("/api/chat")
async def ask_ai(req: ChatRequest):
    context = f"\nSon alert konteksti: {req.alert_context}" if req.alert_context else ""
    messages = [
        {"role": "system", "content": "Sən SentinelAI SOC platformasının baş kibertəhlükəsizlik analitikisən. Qısa, texniki və konkret cavab ver."},
        {"role": "user", "content": f"{req.question}{context}"}
    ]
    prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(prompt, return_tensors="pt").to("cuda")

    def generate():
        with torch.no_grad():
            out = soc_llm.generate(**inputs, max_new_tokens=250, temperature=0.3, do_sample=True, pad_token_id=tokenizer.eos_token_id)
        return tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()

    answer = await asyncio.to_thread(generate)
    return {"answer": answer}

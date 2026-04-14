# 🛡️ LCCDE IDS — Enhanced Cyber Security Dashboard

> **LCCDE: A Decision-Based Ensemble Framework for Intrusion Detection in the Internet of Vehicles**  
> Paper: GLOBECOM 2022 | Dataset: CICIDS2017 | Models: LightGBM · XGBoost · CatBoost

---

## ✨ Features

| # | Feature | Description |
|---|---------|-------------|
| 1 | 🔍 **AI Explainability** | SHAP feature importance for every detection — no black box |
| 2 | 📡 **Real-Time Packet Sniffing** | Live feed simulation (swap Scapy in for real capture) |
| 3 | 🛡️ **Active Response Mode** | Block IPs, isolate nodes, auto-countermeasures |
| 4 | 🗺️ **Geo Threat Map** | pydeck 3D globe showing attack origins |
| 5 | 📊 **Forensics PDF Report** | One-click audit report with threat timeline |
| 6 | 🔊 **Audio / Visual Alerts** | Web Audio API alarm + red border flash on CRITICAL |

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/architcoder1234/AegisFlow.git
cd AegisFlow

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the dashboard
streamlit run app.py
```

Open **http://localhost:8501** in your browser.

---

## 🔌 Connecting Real Packet Sniffing (Scapy)

The app ships with a **simulated** packet engine by default, allowing it to run without root access or external datasets.
To enable **real** capture or use your own data, replace the `simulate_prediction()` call in `app.py` with:

```python
from scapy.all import sniff, IP, TCP, UDP

def live_sniff_callback(pkt):
    if IP in pkt:
        features = extract_features(pkt)   # your feature extractor
        pred = lccde_model.predict([features])[0]
        # push to st.session_state.live_feed ...

sniff(iface="eth0", prn=live_sniff_callback, store=False)
```

> ⚠️ Scapy requires **root / admin** privileges and `pip install scapy`.

---

## 📁 File Structure

```
AegisFlow/
├── app.py              ← Main Streamlit dashboard (all 6 features)
├── requirements.txt    ← Python dependencies
├── setup.sh            ← Automated setup script
├── .gitignore          ← Git ignore rules
└── README.md           ← This file
```

---

## 🧠 Model Architecture

```
LCCDE Ensemble
├── LightGBM   (leader for: BruteForce, Infiltration, PortScan)
├── XGBoost    (leader for: BENIGN, Bot, DoS)
└── CatBoost   (leader for: WebAttack)
     └── Final prediction = leader model with highest confidence per class
```

---

## 📊 Dataset Labels

| ID | Attack Type | Severity |
|----|-------------|----------|
| 0  | BENIGN      | NORMAL   |
| 1  | Bot         | HIGH     |
| 2  | BruteForce  | CRITICAL |
| 3  | DoS         | CRITICAL |
| 4  | Infiltration| CRITICAL |
| 5  | PortScan    | MEDIUM   |
| 6  | WebAttack   | HIGH     |

---

## 📄 Citation

```bibtex
@inproceedings{yang2022lccde,
  title     = {LCCDE: A Decision-Based Ensemble Framework for Intrusion Detection in The Internet of Vehicles},
  author    = {Yang, Li and Shami, Abdallah and Stevens, Gary and de Rusett, Stephen},
  booktitle = {2022 IEEE Global Communications Conference (GLOBECOM)},
  year      = {2022},
  pages     = {1--6}
}
```

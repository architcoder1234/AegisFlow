# 🛡️ AegisFlow v2.0
### Vehicular Intrusion Detection System Dashboard

**AegisFlow** is an advanced network intrusion detection system (IDS) specifically designed for vehicular networks. It leverages an ensemble machine learning engine (LCCDE) to monitor, detect, and visualize real-time network threats.

## ✨ Key Features
- **🚀 LCCDE Ensembe Engine**: Utilizes LightGBM, XGBoost, and CatBoost for high-accuracy threat detection.
- **🖥️ Live Monitoring**: Real-time packet analysis and network topology visualization.
- **📊 Interactive Analytics**: Detailed charts for packet rates, threat timelines, and protocol breakdowns.
- **🎨 Dynamic Themes**: Choose from 4 premium themes: Cyber Dark, Red Alert, Ocean Blue, and Arctic Light.
- **🚨 Threat Intel**: Dedicated logging for detected attacks with severity and confidence scores.

## 🛠️ Quick Start
1. **Clone the Repo**:
   ```bash
   git clone https://github.com/architcoder1234/AegisFlow.git
   cd AegisFlow
   ```
2. **Setup Environment**:
   ```bash
   bash setup.sh
   ```
3. **Run the Dashboard**:
   ```bash
   source venv/bin/activate
   streamlit run app.py
   ```

## 🧠 Technology Stack
- **Dashboard**: Streamlit
- **ML Engine**: LightGBM, CatBoost, XGBoost
- **Graphics**: Plotly, SVG Animations
- **Data Handling**: Pandas, NumPy

---
*Developed for vehicular security research and hackathons.*
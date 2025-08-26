import streamlit as st
import pandas as pd
from pathlib import Path
from utils.recommendations import load_recommendations, suggest
from backend.score import score_events
import yaml

st.set_page_config(page_title="AI-Based Real-Time Cyber Risk Assessment", layout="wide")
st.title("🔐 AI-Based Real-Time Cyber Risk Assessment")
st.caption("Upload events CSV → get risk probabilities, alerts, and mitigation recommendations.")

BASE = Path(__file__).resolve().parent
cfg_path = BASE / "config.yaml"
playbook, threshold = load_recommendations(str(cfg_path))

with st.sidebar:
    st.header("Settings")
    threshold = st.slider("Risk alert threshold", min_value=0.1, max_value=0.95, value=float(threshold), step=0.05)
    st.write("Using recommendations from `config.yaml`.")

sample_path = BASE / "data" / "sample_events.csv"
st.download_button("⬇️ Download sample_events.csv", data=open(sample_path, "rb").read(), file_name="sample_events.csv")

uploaded = st.file_uploader("Upload events CSV", type=["csv"])

if uploaded is None:
    st.info("Upload a CSV with columns like the sample (event_type, severity, vuln_count, asset_criticality, etc.).")
    df = pd.read_csv(sample_path).head(100)
else:
    df = pd.read_csv(uploaded)

scored = score_events(df.copy())
alerts = scored[scored["risk_probability"] >= threshold].copy()

st.subheader("📈 Scored Events")
st.dataframe(scored.head(200))

st.subheader("🚨 Alerts")
st.write(f"Threshold: **{threshold:.2f}** — Alerts: **{len(alerts)}**")
if alerts.empty:
    st.success("No alerts at the current threshold.")
else:
    for _, row in alerts.head(50).iterrows():
        with st.expander(f"ALERT • {row.get('event_type')} • asset={row.get('asset_id')} • risk={row['risk_probability']:.2f}"):
            st.json(row.to_dict())
            recos = suggest(playbook, row.to_dict())
            st.markdown("**Recommended actions:**")
            for r in recos:
                st.markdown(f"- {r}")

# Offer a download of the scored CSV
csv_bytes = scored.to_csv(index=False).encode("utf-8")
st.download_button("⬇️ Download scored CSV", data=csv_bytes, file_name="scored_events.csv")

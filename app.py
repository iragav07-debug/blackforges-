import streamlit as st
import pandas as pd
import hashlib, json, re
from datetime import datetime, timezone
from io import BytesIO

APP_VERSION = "0.1.0"
# Clearly labelled synthetic IOC data for the demo. 203.0.113.0/24 is documentation-only.
DEMO_IOCS = {
    "ips": {"203.0.113.66"},
    "domains": {"malware-demo.example"},
    "hashes": set(),
}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

st.set_page_config(page_title="Cyber Triage", page_icon="🛡️", layout="wide")
st.title("🛡️ Cyber Triage — Digital Forensics MVP")
st.caption(f"Prototype v{APP_VERSION} · Local demo IOC rules · Analyze authorized evidence copies only")

with st.sidebar:
    st.header("Investigation case")
    case_id = st.text_input("Case ID", "CASE-001")
    case_title = st.text_input("Case title", "Demo triage investigation")
    examiner = st.text_input("Examiner / team", "Team 1")
    notes = st.text_area("Examiner notes", "Synthetic demonstration data.")
    st.divider()
    st.subheader("Demo IOC list")
    st.write("IP: `203.0.113.66`")
    st.write("Domain: `malware-demo.example`")
    st.caption("These are labelled demo indicators, not a real threat-intelligence feed.")

uploaded = st.file_uploader(
    "Upload authorized evidence export",
    type=["csv", "txt", "log", "json"],
    help="MVP supports CSV rows or text/log lines. RAW disk images and registry hives are not parsed in this prototype."
)

def score_record(text):
    lower = text.lower()
    reasons = []
    score = 0
    ips = IP_RE.findall(text)
    domains = DOMAIN_RE.findall(text)
    hashes = HASH_RE.findall(text)

    if any(ip in DEMO_IOCS["ips"] for ip in ips):
        score += 40
        reasons.append("Exact match to local demo IOC IP (+40)")
    if any(d.lower() in DEMO_IOCS["domains"] for d in domains):
        score += 40
        reasons.append("Exact match to local demo IOC domain (+40)")
    if any(h.lower() in DEMO_IOCS["hashes"] for h in hashes):
        score += 40
        reasons.append("Exact match to local demo IOC hash (+40)")
    if any(word in lower for word in ["run key", "autorun", "startup persistence", "scheduled task"]):
        score += 20
        reasons.append("Persistence-related keyword (+20)")
    if any(word in lower for word in ["failed login", "login failed", "authentication failure", "invalid password"]):
        score += 15
        reasons.append("Failed-authentication event (+15)")
    if any(word in lower for word in ["\\temp\\", "/tmp/", "appdata\\roaming", "downloads/"]):
        score += 10
        reasons.append("Potentially unusual execution/storage path (+10)")
    if len(reasons) >= 2:
        score += 15
        reasons.append("Corroborating indicators in same record (+15)")
    score = min(score, 100)
    severity = "High" if score >= 70 else ("Medium" if score >= 40 else "Low")
    return score, severity, reasons, ips, domains, hashes

if uploaded:
    raw = uploaded.getvalue()
    sha256 = hashlib.sha256(raw).hexdigest()
    st.subheader("Evidence metadata")
    m1, m2, m3 = st.columns(3)
    m1.metric("File name", uploaded.name)
    m2.metric("Size", f"{len(raw):,} bytes")
    m3.metric("SHA-256", sha256)
    st.code(sha256, language=None)
    st.info("The uploaded bytes are analyzed in memory; this prototype does not overwrite the source file. A matching hash shows byte identity at the time measured, not authenticity or maliciousness.")

    records = []
    parse_error = None
    try:
        if uploaded.name.lower().endswith(".csv"):
            df = pd.read_csv(BytesIO(raw), dtype=str, keep_default_na=False)
            for idx, row in df.iterrows():
                text = " | ".join(f"{col}={val}" for col, val in row.items())
                timestamp = next((str(v) for k, v in row.items() if any(x in str(k).lower() for x in ["time", "date", "timestamp"])), "")
                records.append({"record_no": int(idx)+2, "timestamp": timestamp, "text": text})
        elif uploaded.name.lower().endswith(".json"):
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            items = obj if isinstance(obj, list) else [obj]
            for idx, item in enumerate(items, start=1):
                text = json.dumps(item, ensure_ascii=False)
                timestamp = str(item.get("timestamp", item.get("time", item.get("date", "")))) if isinstance(item, dict) else ""
                records.append({"record_no": idx, "timestamp": timestamp, "text": text})
        else:
            content = raw.decode("utf-8", errors="replace")
            records = [{"record_no": idx, "timestamp": "", "text": line}
                       for idx, line in enumerate(content.splitlines(), start=1) if line.strip()]
    except Exception as exc:
        parse_error = str(exc)

    if parse_error:
        st.error(f"Could not parse this file safely: {parse_error}")
    elif not records:
        st.warning("No records found in this file.")
    else:
        findings = []
        for rec in records:
            score, severity, reasons, ips, domains, hashes = score_record(rec["text"])
            if reasons:
                findings.append({
                    "case_id": case_id, "record_no": rec["record_no"],
                    "timestamp": rec["timestamp"], "source_file": uploaded.name,
                    "severity": severity, "score": score,
                    "reasons": "; ".join(reasons),
                    "matched_ips": ", ".join(ips), "matched_domains": ", ".join(domains),
                    "matched_hashes": ", ".join(hashes),
                    "review_status": "Needs Review", "examiner_note": "",
                    "observed_record": rec["text"]
                })

        all_rows = pd.DataFrame([{
            "record_no": r["record_no"], "timestamp": r["timestamp"], "source_file": uploaded.name,
            "record": r["text"]
        } for r in records])

        fdf = pd.DataFrame(findings)
        st.subheader("Analysis summary")
        a, b, c, d = st.columns(4)
        a.metric("Records scanned", len(records))
        b.metric("Findings", len(fdf))
        c.metric("High priority", int((fdf["severity"] == "High").sum()) if not fdf.empty else 0)
        d.metric("Medium priority", int((fdf["severity"] == "Medium").sum()) if not fdf.empty else 0)

        if fdf.empty:
            st.success("No configured demo rules matched. This does not prove the evidence is clean.")
        else:
            st.warning("Alerts are heuristic leads for human review, not a verdict that activity is malicious.")
            st.dataframe(fdf[["record_no","timestamp","severity","score","reasons","matched_ips","matched_domains","review_status"]], use_container_width=True)
            selected = st.selectbox("Choose finding to review", list(range(len(fdf))), format_func=lambda i: f"Record {fdf.iloc[i]['record_no']} · {fdf.iloc[i]['severity']} · score {fdf.iloc[i]['score']}")
            item = fdf.iloc[selected]
            st.markdown("#### Finding detail")
            st.write("**Observed record:**", item["observed_record"])
            st.write("**Why flagged:**", item["reasons"])
            st.write("**Source reference:**", f"{item['source_file']} — record/line {item['record_no']}")
            statuses = ["Needs Review", "Confirmed", "Dismissed", "False Positive"]
            new_status = st.selectbox("Review status", statuses, index=statuses.index(item["review_status"]))
            new_note = st.text_input("Examiner note", item["examiner_note"])
            if st.button("Apply review to selected finding"):
                fdf.loc[selected, "review_status"] = new_status
                fdf.loc[selected, "examiner_note"] = new_note
                st.success("Review updated for this session. Export to preserve it.")

        st.subheader("Event timeline")
        if not fdf.empty and fdf["timestamp"].astype(str).str.strip().any():
            timeline = fdf.copy()
            st.dataframe(timeline[["timestamp","record_no","severity","score","reasons"]].sort_values("timestamp"), use_container_width=True)
        else:
            st.caption("No usable timestamps were detected in findings. Source line/record order is still available.")

        st.subheader("Export investigation data")
        case = {
            "case": {"case_id": case_id, "title": case_title, "examiner": examiner, "notes": notes,
                     "created_at_utc": datetime.now(timezone.utc).isoformat(), "tool_version": APP_VERSION},
            "evidence": [{"file_name": uploaded.name, "size_bytes": len(raw), "sha256": sha256,
                          "handling": "Analyzed in memory; original file not modified by this app"}],
            "findings": findings,
            "limitations": ["Supports CSV, JSON, TXT and LOG exports only.", "Demo IOC list is synthetic and local.",
                            "Rule-based triage only; no trained ML model.", "Alerts require human verification."]
        }
        # Include the current review table values in exports.
        if not fdf.empty:
            case["findings"] = fdf.to_dict(orient="records")
        col1, col2, col3 = st.columns(3)
        col1.download_button("Download findings CSV", data=(fdf.to_csv(index=False) if not fdf.empty else "case_id,record_no,severity,score,reasons\n").encode("utf-8"), file_name=f"{case_id}_findings.csv", mime="text/csv")
        col2.download_button("Download case JSON", data=json.dumps(case, indent=2, ensure_ascii=False, default=str).encode("utf-8"), file_name=f"{case_id}_report.json", mime="application/json")
        col3.download_button("Download scanned records CSV", data=all_rows.to_csv(index=False).encode("utf-8"), file_name=f"{case_id}_records.csv", mime="text/csv")
else:
    st.markdown("### Quick demo")
    st.write("Upload the included `sample_evidence.csv` to see IOC matching, scoring, findings, timeline, and exports.")
    st.write("Suggested demo sequence: upload → show SHA-256 → inspect finding reason/source → export JSON/CSV.")
    st.caption("Scope note: this is a deliberately small hackathon MVP, not a full forensic suite.")

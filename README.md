# Cyber Triage MVP

## What it does
- Creates a lightweight case header
- Accepts CSV, JSON, TXT, and LOG evidence exports
- Calculates SHA-256 of the uploaded bytes
- Scans records for a clearly labelled local demo IOC and simple suspicious-event rules
- Produces explainable scores, severity bands, finding review status, and a basic timeline
- Exports findings and case data as CSV and JSON

## Run locally
1. Install Python 3.10+.
2. Open a terminal in this folder.
3. Run:
   ```bash
   python -m venv .venv
   source .venv/bin/activate   # macOS/Linux
   # Windows: .venv\Scripts\activate
   python -m pip install -r requirements.txt
   streamlit run app.py
   ```
4. Upload `sample_evidence.csv`.

## Demo rules
- Exact match to `203.0.113.66` or `malware-demo.example`: +40
- Persistence-related keyword: +20
- Failed-authentication event: +15
- Potentially unusual path: +10
- Two or more indicators in one record: +15 corroboration
- 70–100 High, 40–69 Medium, 0–39 Low

The IOC is synthetic/documentation-only demo data, not a live threat feed. Rules are heuristics, not proof of compromise.

## Important limitations
- Does not parse RAW disk images, registry hives, or packet captures.
- Does not execute files from evidence or scan external systems.
- CSV/JSON/text parsing only; timestamps are displayed as supplied and timezone is not inferred.
- Source file is not modified by this app, but production forensic handling should use verified working copies/read-only mounts and a proper chain-of-custody process.
- Review changes are session-based; export the case JSON/CSV to preserve the reviewed result.
- PDF export and trained ML are not implemented in this MVP; don't claim otherwise in the demo.

## Suggested 3-person team split
1. UI/demo: Streamlit layout, dashboard, finding review.
2. Analysis: hash, parsing, IOC/rule scoring, tests.
3. Reporting/testing: exports, sample evidence, run-through, limitations.

## Demo script (60–90 seconds)
1. Create/show case ID.
2. Upload `sample_evidence.csv`.
3. Show file metadata and SHA-256.
4. Open the High/Medium finding and explain its matched indicator and source record.
5. Explain score factors and say it is a lead for investigator review, not a verdict.
6. Download JSON and CSV.
7. State limitations honestly.

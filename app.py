"""AI Privacy Firewall - Streamlit website.  Run:  streamlit run app.py

Pure Python UI. All detection, redaction, auditing and restoration run locally inside this
process. Only the *audited, sanitized* payload can ever be sent to an AI provider.
"""
import json
import os
import re
import time
from datetime import datetime, timezone

import streamlit as st

from firewall import (Vault, redact, audit, restore, simulate, gemini, run_selftest, demo_sample,
                      risk_score, risk_label, MODES, APPROVED, REVIEW, BLOCKED, vision)

TAGLINE = "Use AI. Not at the cost of your privacy."
MAX_CHARS = 100_000
PH_RE = re.compile(r"\[[A-Z_]+_\d+\]")

st.set_page_config(page_title="AI Privacy Firewall", page_icon="🛡️", layout="wide")
ss = st.session_state
for k, v in {"vault": Vault(), "log": [], "scans": 0, "res": None, "inp": "", "out": "", "resp": None,
             "sent": set(), "restored": False, "selftest": None, "shot": None, "pipeline": None}.items():
    ss.setdefault(k, v)


def md_escape(s: str, inline=False) -> str:
    s = re.sub(r"([\\`*_{}\[\]()#+\-.!|>~$:<])", r"\\\1", s)
    return s.replace("\n", " " if inline else "  \n")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------- callbacks (run before the next render, so widget state can be set safely) ----------
def load_sample():
    ss.inp = demo_sample()


def load_file():
    f = ss.get("upfile")
    if f is not None:
        if f.size > 500_000:
            st.toast("File too large (500 KB max)")
            return
        ss.inp = f.getvalue().decode("utf-8", errors="replace")[:MAX_CHARS]


def clear_all():
    ss.inp = ""; ss.out = ""; ss.res = None; ss.resp = None; ss.restored = False; ss.pipeline = None


def end_session():
    ss.vault.wipe(); ss.log = []; ss.scans = 0; ss.sent = set(); ss.shot = None
    clear_all()


def do_scan():
    raw = ss.inp[:MAX_CHARS]
    if not raw.strip():
        return
    mode = ss.mode_label.lower()
    res = redact(raw, mode, ss.vault)
    t = time.perf_counter(); a = audit(res.sanitized, ss.vault); audit_ms = (time.perf_counter() - t) * 1000
    ss.res, ss.out, ss.resp, ss.restored = res, res.sanitized, None, False
    ss.scans += 1
    ss.pipeline = [("Scanning", 0.0), ("Detecting", res.timings["detect_ms"]), ("Redacting", res.timings["redact_ms"]), ("Auditing", audit_ms), (a.status, None)]
    ts = now()
    for f in res.findings:
        ss.log.append({"time": ts, "source": "text", "category": f.type, "method": f.method, "confidence": round(f.conf, 2),
                       "severity": f.sev, "action": f.action, "placeholder": f.placeholder or None, "outbound_audit": a.status})
    ss.log = ss.log[-500:]


def do_send():
    payload = ss.out
    a = audit(payload, ss.vault)                      # fresh gate check at the moment of sending
    if a.status == BLOCKED or (a.status != APPROVED and not ss.reviewed) or not ss.approve:
        ss.resp = "Transmission refused by the outbound auditor."
        return
    ss.sent = set(PH_RE.findall(payload))
    task = ss.task
    try:
        if ss.provider.startswith("Gemini"):
            key = ss.apikey or os.getenv("GEMINI_API_KEY", "")
            if not key:
                raise ValueError("Enter a Gemini API key")
            ss.resp = gemini(task, payload, key)
        else:
            ss.resp = simulate(task, payload, ss.hostile)
    except Exception as e:
        ss.resp = f"Request failed: {e}. (Your payload was still sanitized; use the local simulator if offline.)"
    ss.restored = False


def show_gate(a):
    lines = "".join("\n- " + md_escape(i["message"], True) for i in a.issues)
    if a.status == APPROVED:
        st.success("**APPROVED** – no detected raw sensitive values remain" + lines)
    elif a.status == REVIEW:
        st.warning("**REVIEW REQUIRED** – user attention needed" + lines)
    else:
        st.error("**BLOCKED** – transmission not allowed" + lines)


# ---------- sidebar: privacy mode is always visible ----------
with st.sidebar:
    st.title("🛡️ AI Privacy Firewall")
    st.caption(TAGLINE)
    st.radio("Privacy mode", ["Balanced", "Paranoid"], key="mode_label")
    mode = ss.mode_label.lower()
    st.info(MODES[mode]["blurb"])
    st.caption("Both modes pass through the same mandatory outbound auditor.")
    st.divider()
    st.caption(f"Vault: {len(ss.vault)} entries (memory only) · Scans: {ss.scans}")
    st.button("End session (wipe vault and log)", on_click=end_session)

tabs = st.tabs(["Home", "Scanner", "Screenshot Protection", "Audit Logs", "Security Testing", "About & Limits"])

# ---------- Home ----------
with tabs[0]:
    st.title("Use AI. Not at the cost of your privacy.")
    st.write("AI Privacy Firewall finds personal data and credentials in your text, HTML and screenshots, replaces them locally "
             "with placeholders, and verifies the outgoing payload with an independent auditor before anything can leave your device.")
    cols = st.columns(6)
    for c, s in zip(cols, ["1 Detect", "2 Redact", "3 Verify", "4 Approve", "5 Process", "6 Restore"]):
        c.info(s)
    a, b, c = st.columns(3)
    a.subheader("Local detection"); a.write("Regex, Verhoeff and Luhn checksums and context scoring for Aadhaar, PAN, GSTIN, IFSC, UPI, cards, phones, emails, passwords, API keys, JWTs and private keys.")
    b.subheader("Mandatory auditor"); b.write("A deterministic gate re-scans the payload, searches for every vault value and can block the whole workflow. It never trusts an AI's claim that content is safe.")
    c.subheader("Safe restoration"); c.write("Only placeholders from this session that were actually sent can be restored. Unknown or invented ones are rejected.")
    st.caption("Indicative protection only. No privacy guarantee is claimed. Open the Scanner tab to begin.")

# ---------- Scanner ----------
with tabs[1]:
    res = ss.res
    sens = [f for f in res.findings if f.conf >= 0.4] if res else []
    red = [f for f in sens if f.action == "redacted"]
    live = audit(ss.out, ss.vault) if ss.out.strip() else None
    ini = risk_score(sens); resid = risk_score([f for f in sens if f.action != "redacted"])
    fin = max(resid, 90) if live and live.status == BLOCKED else resid
    m = st.columns(6)
    m[0].metric("Mode", MODES[mode]["label"]); m[1].metric("Sensitive items", len(sens)); m[2].metric("Items redacted", len(red))
    m[3].metric("High-risk credentials", len([f for f in sens if f.sev == "critical"])); m[4].metric("Initial risk", f"{ini} ({risk_label(ini)})")
    m[5].metric("Final risk", f"{fin} ({risk_label(fin)})")
    st.caption(f"Categories detected: {len({f.type for f in sens})} · Outbound audit: {live.status if live else '–'} · Scores are indicative, not a guarantee of security.")
    if ss.pipeline:
        st.caption("Pipeline: " + "  →  ".join(f"{n} ✓" + (f" ({ms:.1f} ms)" if ms else "") if ms is not None else f"**{n}**" for n, ms in ss.pipeline))

    left, right = st.columns(2)
    with left:
        st.subheader("Input (text, HTML, JSON, document text)")
        st.text_area("Paste content", key="inp", height=260, label_visibility="collapsed", placeholder="Paste content here, or load the demo sample…")
        b1, b2, b3 = st.columns(3)
        b1.button("Scan & Redact", type="primary", on_click=do_scan, use_container_width=True)
        b2.button("Load demo sample", on_click=load_sample, use_container_width=True)
        b3.button("Clear", on_click=clear_all, use_container_width=True)
        st.file_uploader("Or load a text file (txt, html, json, md, csv)", type=["txt", "html", "htm", "json", "md", "csv"], key="upfile", on_change=load_file)
    with right:
        st.subheader("Sanitized payload (editable – the auditor re-checks it)")
        st.text_area("Sanitized", key="out", height=260, label_visibility="collapsed", placeholder="Sanitized output appears here")
        if live:
            show_gate(live)
        else:
            st.info("Outbound auditor: waiting for a payload")

    if res:
        st.subheader("Detection map of the original")
        st.caption(":red-background[redacted]  :orange-background[needs review]  :gray-background[retained]")
        text, pos, parts = res.original[:5000], 0, []
        for f in res.findings:
            if f.start >= len(text):
                break
            parts.append(md_escape(text[pos:f.start]))
            col = {"redacted": "red", "review": "orange", "retained": "gray"}[f.action]
            parts.append(f":{col}-background[{md_escape(text[f.start:f.end], True)}]")
            pos = f.end
        parts.append(md_escape(text[pos:]))
        st.markdown("".join(parts))
        if res.invisible_removed:
            st.caption(f"{res.invisible_removed} invisible character(s) were removed before scanning.")
        st.subheader("Decisions (original values are never shown here)")
        st.dataframe([{"Category": f.type, "Method": f.method, "Confidence": f"{round(f.conf*100)}%", "Severity": f.sev,
                       "Decision": {"redacted": "Redacted as " + f.placeholder, "review": "Flagged for review", "retained": "Retained (low confidence)"}[f.action],
                       "Why": f.reason} for f in res.findings], use_container_width=True, hide_index=True)

    st.subheader("AI assistant – only the sanitized payload is transmitted")
    c1, c2, c3 = st.columns(3)
    c1.selectbox("Task", ["Summarise", "Explain", "Draft a reply", "Analyse"], key="task")
    c2.selectbox("Provider", ["Local simulator (offline)", "Gemini API (needs key and network)"], key="provider")
    c3.text_input("Gemini API key (memory only; or set GEMINI_API_KEY)", type="password", key="apikey")
    k1, k2, k3 = st.columns(3)
    k1.checkbox("I reviewed the sanitized payload and approve sending it", key="approve")
    k2.checkbox("I reviewed the flagged items (needed for amber)", key="reviewed")
    k3.checkbox("Simulate an AI inventing a placeholder", key="hostile")
    can_send = bool(live) and live.status != BLOCKED and ss.approve and (live.status == APPROVED or ss.reviewed)
    s1, s2 = st.columns(2)
    s1.button("Send sanitized payload", type="primary", on_click=do_send, disabled=not can_send, use_container_width=True)
    if ss.resp:
        st.subheader("AI response")
        st.code(ss.resp, language=None, wrap_lines=True)
        s2.button("Restore placeholders locally", on_click=lambda: ss.update(restored=True), use_container_width=True)
        if ss.restored:
            r = restore(ss.resp, ss.vault, ss.sent)
            md = "".join(md_escape(t) if k == "text" else f":green-background[{md_escape(t, True)}]" if k == "restored" else f":red-background[{md_escape(t, True)}]" for k, t in r.segments)
            st.markdown(md)
            st.caption(f"Restored locally: {r.restored}. Rejected (unknown or not sent this session): {', '.join(r.rejected) or 'none'}.")

# ---------- Screenshot protection ----------
with tabs[2]:
    st.subheader("Screenshot protection (runs locally, nothing is uploaded)")
    if not vision.OCR_AVAILABLE:
        st.warning("Tesseract OCR is not installed, so text in screenshots will NOT be detected. See the README to install it. Face blurring still works.")
    up = st.file_uploader("Upload a screenshot", type=["png", "jpg", "jpeg"], key="shot_up")
    o1, o2, o3 = st.columns(3)
    o1.checkbox("Blur faces", True, key="sh_faces")
    o2.checkbox("OCR: mask detected PII text", True, key="sh_ocr")
    o3.radio("Mask style", ["Black box", "Pixelate"], horizontal=True, key="sh_style")
    if st.button("Protect screenshot", type="primary", disabled=up is None):
        try:
            with st.spinner("Detecting faces and reading text locally…"):
                ss.shot = vision.protect_image(up.getvalue(), mode, ss.sh_faces, ss.sh_ocr, "pixelate" if ss.sh_style == "Pixelate" else "block")
            ts = now()
            for r in ss.shot.regions:
                ss.log.append({"time": ts, "source": "screenshot", "category": r["category"], "method": r["method"], "confidence": r["confidence"],
                               "severity": r["severity"], "action": r["action"], "placeholder": None, "outbound_audit": "n/a"})
        except Exception as e:
            st.error(f"Could not process the image: {e}")
    sh = ss.shot
    if sh:
        i1, i2 = st.columns(2)
        i1.image(sh.original_png, caption="Original")
        i2.image(sh.protected_png, caption="Protected")
        st.write(f"Faces blurred: **{sh.faces}** · Text regions found: **{len(sh.regions)}** · OCR ran: **{sh.ocr_ran}**")
        if sh.regions:
            st.dataframe([{k: v for k, v in r.items() if k != "box"} for r in sh.regions], use_container_width=True, hide_index=True)
        for n in sh.notes:
            st.caption(n)
        st.download_button("Download protected image", sh.protected_png, "protected.png", "image/png")
        st.caption("Review the result by eye before sharing. Automatic detection can miss faces and text.")

# ---------- Audit logs ----------
with tabs[3]:
    st.subheader("Audit log (raw sensitive values are never recorded)")
    if ss.log:
        st.dataframe(ss.log, use_container_width=True, hide_index=True)
        st.download_button("Download JSON report", json.dumps(ss.log, indent=2), "privacy_audit_report.json", "application/json")
    else:
        st.info("No entries yet. Run a scan first.")

# ---------- Security testing ----------
with tabs[4]:
    st.subheader("Self-test and bypass stress test")
    st.caption("Results are computed live from the real engine. Nothing is hard-coded to pass.")
    st.button("Run self-test", type="primary", on_click=lambda: ss.update(selftest=run_selftest()))
    t = ss.selftest
    if t:
        mt = t["metrics"]
        q = st.columns(6)
        q[0].metric("Test cases", mt["cases"]); q[1].metric("Precision", f"{mt['precision']*100:.1f}%"); q[2].metric("Recall", f"{mt['recall']*100:.1f}%")
        q[3].metric("F1 score", f"{mt['f1']*100:.1f}%"); q[4].metric("Cases fully correct", mt["fully_correct"]); q[5].metric("Audit pass rate", f"{mt['audit_pass']*100:.1f}%", mt["audit_counts"], delta_color="off")
        if t["failures"]:
            st.error(f"{len(t['failures'])} case(s) failed – see the table.")
        st.dataframe(t["rows"], use_container_width=True, hide_index=True)

# ---------- About ----------
with tabs[5]:
    st.subheader("Implemented")
    st.markdown("""
- Rule, checksum (Verhoeff, Luhn) and context detection for Aadhaar, PAN, GSTIN, IFSC, UPI, phone, email, bank account, cards, CVV/PIN/OTP, passwords, API keys, JWT, private keys, passport, voter ID, and labelled names
- Balanced and Paranoid modes, reversible placeholders, memory-only vault, independent outbound auditor, validated local restoration
- HTML / JSON / script scanning (password inputs, hidden comments, embedded keys)
- Screenshot protection: OpenCV face blur and Tesseract OCR with PII masking, before-and-after comparison
- Audit log, indicative risk score, live self-test with real metrics
""")
    st.subheader("Not implemented (future scope)")
    st.markdown("""
- Microsoft Presidio / spaCy NER: names rely on label rules, and postal addresses are not detected
- Chrome extension: no network interception exists; the `firewall` package is built to be embedded in one
- Face detection is a classic Haar cascade (frontal faces); MediaPipe would be more robust
- OCR can miss small or stylised text, so screenshots must still be reviewed by eye
""")
    st.caption("Scores and detections are indicative. No privacy guarantee is claimed.")

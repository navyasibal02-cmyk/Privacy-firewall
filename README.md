# AI Privacy Firewall
**Use AI. Not at the cost of your privacy.**

DETECT -> REDACT -> VERIFY -> APPROVE -> PROCESS -> RESTORE. A pure-Python (Streamlit) website; no HTML to edit.

## Run it
```bash
cd ai_privacy_firewall
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py               # opens http://localhost:8501
```
Screenshot OCR needs the Tesseract program (text and face-blur features work without it):
- Windows: install from https://github.com/UB-Mannheim/tesseract/wiki and add it to PATH
- macOS: `brew install tesseract`
- Ubuntu/Debian: `sudo apt install tesseract-ocr`

Verify before demo day: `python -m unittest discover -s tests -v`

Optional AI: set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`) or paste a key in the app. The offline simulator needs nothing.

## Public link (free)
Push this folder to GitHub, then deploy it at https://share.streamlit.io (main file `app.py`). `packages.txt` installs Tesseract there.

## Project layout
```
app.py                  Streamlit website (UI only)
firewall/detector.py    Detection + risk scoring (regex, Verhoeff, Luhn, context)
firewall/redactor.py    Redaction agent, Balanced/Paranoid modes
firewall/vault.py       Memory-only vault (repr/pickle blocked)
firewall/auditor.py     Independent outbound auditor (can BLOCK)
firewall/restorer.py    Validated local restoration
firewall/vision.py      OpenCV face blur + Tesseract OCR masking
firewall/llm.py         Task agent: offline simulator, optional Gemini
firewall/selftest.py    49 live test cases + bypass tests
tests/test_core.py      unit tests
```

## Demo script (5 min)
1. Home: state the flow. Scanner: **Load demo sample**, Balanced, **Scan & Redact**. Show the detection map, placeholders and decision table.
2. Amber status: the ambiguous tracking number is flagged. Switch to **Paranoid**, scan again: green.
3. Edit the sanitized box and paste a raw phone number: the auditor turns red and **Send** stays disabled.
4. Approve, send with the simulator (tick "Simulate an AI inventing a placeholder"), click **Restore**: real values return, `[PHONE_99]` is rejected.
5. Screenshot Protection: upload a screenshot containing an email/phone; show the before/after.
6. Security Testing: **Run self-test** and read the real metrics. Audit Logs: show there are no raw values.

## Likely judge questions
- *Is anything sent to the cloud for detection?* No. Detection, OCR and face blur run locally; only the audited, sanitized text can go out, and only after explicit approval.
- *What if the redactor misses something?* The auditor is a separate module: it re-scans with the strictest rules, searches for every vault value (ignoring spaces, dashes, case, zero-width characters) and can block.
- *Is a valid checksum proof of a real Aadhaar/card?* No. Confidence also depends on context words, so an order number is not treated as an ID.
- *Why not an LLM for detection?* Deterministic checks are testable and cannot be prompt-injected. The LLM only performs the user's task.
- *Can an AI response inject placeholders?* Restoration only accepts placeholders from this session that were in the sent payload.
- *Limitations?* No Presidio/spaCy NER (names use label rules, no addresses), Haar-cascade faces (frontal), OCR can miss text, no browser extension yet.

## Implemented vs future scope
Implemented: everything above, including text/HTML/JSON scanning, screenshot masking, audit log, risk score, self-test.
Future: Presidio/spaCy NER and address detection, MediaPipe faces, Chrome extension that intercepts agent requests before they leave the browser, PDF/DOCX input.

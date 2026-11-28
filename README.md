# TrustTrace - AI Agent Firewall
Gateway between an AI agent and its tools. Checks identity, role, user intent, arguments and provenance on every tool call, decides ALLOW / BLOCK / CONFIRM, and keeps a hash-chained audit log.
Run: `pip install -r requirements.txt` then `streamlit run app.py` (CLI test: `python firewall.py`).
Uses mock tools and fake data only. Known limitation: a malicious message body sent to an authorized recipient (scenario A10).

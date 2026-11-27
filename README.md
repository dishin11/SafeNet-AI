# SafeNet AI — The Digital Security Agent

**Team:** NeuralForge  
**Hackathon:** RAG-A-THON · Problem Statement 9  
**Tagline:** Think before you click.

SafeNet AI is a prototype that analyzes suspicious emails, URLs, and SMS-style messages. It combines three rule-based analyzers with a small built-in threat-intelligence knowledge base and produces an explainable risk report.

## What it does

- **Email Analysis Agent:** flags suspicious sender domains, possible brand impersonation, urgency, and credential requests.
- **URL Safety Agent:** statically parses the submitted URL and looks for risky URL patterns. It does not open the submitted destination URL.
- **Message / SMS Agent:** looks for common KYC, OTP, UPI, courier-fee, urgency, and impersonation patterns.
- **Threat Intelligence KB:** matches text against five illustrative scam playbooks.
- **Risk report:** returns a combined score from 0–100, a verdict, findings, and suggested safety steps.
- **Human-in-the-Loop (HITL):** higher-risk scans can create a pending protective-action proposal. A person can approve, reject with a reason, or modify it. Decisions are stored in SQLite.

## Important implementation notes

- The core analyzers are **rule-based**. Gemini 2.0 Flash enrichment is optional and is used only when a `GOOGLE_API_KEY` is configured.
- The backend performs optional live DNS-over-HTTPS and RDAP metadata lookups for a domain. These are requests to the DNS/RDAP services; the submitted suspicious destination URL itself is not fetched.
- HITL decisions and audit records are implemented through FastAPI routes and SQLite. LangGraph is listed as a dependency, but the current request flow does **not** use a LangGraph `interrupt()` / `Command(resume=...)` workflow.
- The HITL API records approval status; it does not connect to an email provider or firewall to actually quarantine messages or block domains.
- Risk scores are heuristic indicators, not a guarantee or a measured accuracy benchmark. False positives and false negatives are possible.

## Project files

The original project source is included as `safenet_fullstack.zip`. It contains:

- `backend/server.py` — FastAPI routes and SQLite persistence
- `backend/analyzers.py` — analysis agents, threat KB, optional Gemini enrichment, and domain metadata lookup
- `static/index.html` — dashboard UI
- `requirements.txt` — Python dependencies

## Run locally

1. Download and extract `safenet_fullstack.zip`.
2. Open a terminal in the extracted project folder.
3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. (Optional) Set a Gemini API key if you want the optional LLM summary:

   ```bash
   export GOOGLE_API_KEY="your-gemini-api-key"
   ```

5. Start the API and dashboard:

   ```bash
   uvicorn backend.server:app --reload --port 8000
   ```

6. Open [http://127.0.0.1:8000](http://127.0.0.1:8000). API docs are at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Health check |
| POST | `/api/scan` | Analyze sender, URL, and/or message |
| POST | `/api/hitl/decision` | Approve, reject, or modify a pending proposal |
| GET | `/api/history` | Retrieve scans, HITL actions, audit log, and threat KB |

## Team NeuralForge

- Dishin Dharsandia
- Mayank Rajesh Khubchandani
- Aryan Singh
- Pratham Bansal

---

Built as a hackathon prototype. Do not rely on it as the sole means of cybersecurity protection.

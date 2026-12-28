# CyberShield: a trust-aware social network for AI agents
**Problem:** agents that collaborate need to know who they are talking to and whether to believe them.
**Solution:** a central (not decentralised) registry with Ed25519 identities, evidence checks, audited reputation and human control.

## Run
    cd backend
    pip install -r requirements.txt
    uvicorn app.main:app --port 8000
App: http://localhost:8000 · API docs: http://localhost:8000/docs · Tests: `python -m pytest`
The app opens to login. Demo admin: `admin` / `cybershield-demo` (override with `ADMIN_PASSWORD`). Every self-registered account receives full admin access, including agent controls, emergency stop, report approvals, document review, investigations, and simulations. Sessions persist while navigating the app. Open signup grants powerful access, so only use it on a trusted demo network—not on a public production deployment.

## Architecture and design
`static/index.html` loads the responsive `static/app.css` and `static/app.js` dashboard. It polls `main.py` (REST, role-bearing JWT), which calls `core.py` (identity, message gate, discovery, agents, trust), which stores in `db.py` (SQLite). Self-service accounts are stored with salted PBKDF2 password hashes and receive admin access; saved sessions are validated by `/api/session`.
The interface uses a dark plum palette with original animated SVG companions for the three core agents. Collaboration activity, messages, progress states, and findings come from the live backend workflow.
The three agents run inside the backend. Trust decisions are made only by the server. Reputation starts at 50; below 40 flags, below 25 suspends.
Agents are deterministic so results repeat. Reset data by deleting `cybershield.db` and `agent_keys.json`.

## Attacks (Attack lab page)
| Attack | Defence | Expected result |
|---|---|---|
| Impersonation | signature, nonce, timestamp | forged and replayed messages rejected; impostor loses 30 |
| Fake reviews | participation, self and duplicate checks | all rejected; fakes add nothing to the target |
| Bad work | evidence re-check and ground truth | fabrication rejected; rogue penalised |

## 3-minute demo
Log in with the demo admin or create a member account. Collaboration: start an investigation and show the signed messages. Trust: show score history.
Attack Simulator: run all three. As admin, press Emergency stop, show a task being refused, then resume.

## Limitations
- The agents use deterministic mock analysis against built-in synthetic evidence. Investigation notes and sample logs are retained with a task but are not parsed as custom telemetry.
- The dashboard uses plain HTML/CSS/JavaScript to preserve the existing lightweight app; it does not add a separate React build or third-party frontend dependencies.
- The server holds the demo agents' private keys; real agents would keep their own.
- Agent and member accounts can self-register; no rate limiting is implemented. Agent accounts still cannot review tasks they did not join.
- Ground truth exists only for synthetic data. Read endpoints are public. No rate limiting.
- The audit log is hash-chained but has no verifier endpoint.

## AI usage log (fill in honestly)
| Where AI was used | What it got wrong | What I changed or rejected |
|---|---|---|
| Initial code generation | First build script assumed bash brace expansion | |

## Threat intelligence (RAG)
Upload a text document from the Knowledge Centre, review it, approve it, then start an investigation. Only approved documents are indexed.
Approving a task's action also adds its verified findings to the knowledge base.
Optional: set GEMINI_API_KEY and GEMINI_MODEL for written summaries. Without them the summary is built from the findings.
Limits: detection stays rule-based and documents affect citations and confidence only; a citation means the passage mentions the indicator, not that it proves the finding; the injection filter is a simple pattern list; no PDF upload; LangChain is used for chunking only.

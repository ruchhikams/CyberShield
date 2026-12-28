"""Identity, messaging, trust, discovery, the three agents and the workflow."""
import base64, hashlib, json, os, threading, time, uuid
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .db import *
from . import rag

LOCK = threading.RLock()
KEYFILE = os.getenv("KEYFILE", "agent_keys.json")  # demo agents' private keys, never in the DB
KEYS = json.load(open(KEYFILE)) if os.path.exists(KEYFILE) else {}

class Denied(Exception): pass

b64 = lambda b: base64.b64encode(b).decode()
canon = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")).encode()

def new_keypair():
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    return b64(raw), b64(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))

def sign(private, data):
    return b64(Ed25519PrivateKey.from_private_bytes(base64.b64decode(private)).sign(canon(data)))

def verify(public, data, sig):
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public)).verify(base64.b64decode(sig), canon(data))
        return True
    except Exception:
        return False

def audit(kind, actor, detail):
    with LOCK, Session.begin() as s:
        last = s.query(Audit).order_by(Audit.id.desc()).first()
        row = dict(kind=kind, actor=actor, detail=detail, ts=time.time(), prev=last.hash if last else "0")
        s.add(Audit(**row, hash=hashlib.sha256(canon(row)).hexdigest()))

def stopped():
    with Session() as s:
        c = s.get(Control, "stop")
        return bool(c and c.value == "1")

def get(model, key):
    with Session() as s:
        return s.get(model, key)

def register(name, owner, description, capabilities, public_key, test=False):
    a = Agent(id="agt_" + uuid.uuid4().hex[:8], name=name, owner=owner, description=description,
              capabilities=capabilities, permissions=["collaborate", "report", "review"],
              public_key=public_key, test_account=test)
    with LOCK, Session.begin() as s:
        s.add(a)
    audit("registration", a.id, name)
    return a

def local_agent(name, caps, desc="Demo agent", owner="CyberShield Lab", test=False):
    priv, pub = new_keypair()
    a = register(name, owner, desc, caps, pub, test)
    KEYS[a.id] = priv
    with open(KEYFILE, "w") as f:
        json.dump(KEYS, f)
    return a

def envelope(sender, receiver, task_id, type_, payload):
    return dict(sender=sender, receiver=receiver, task_id=task_id, type=type_, payload=payload,
                timestamp=time.time(), nonce=uuid.uuid4().hex)

def deliver(msg, signature):
    """The single gate every agent message passes through."""
    with LOCK:
        a = get(Agent, msg["sender"])
        reason = ("emergency stop active" if stopped() else
                  "unknown sender" if not a else
                  "sender suspended" if a.status == "suspended" else
                  "invalid signature" if not verify(a.public_key, msg, signature) else
                  "stale timestamp" if abs(time.time() - msg["timestamp"]) > 120 else None)
        if not reason:
            with Session() as s:
                if s.query(Message).filter_by(nonce=msg["nonce"]).first():
                    reason = "replayed message"
        if reason:
            audit("rejected_message", msg["sender"], reason)
            raise Denied(reason)
        with Session.begin() as s:
            s.add(Message(**msg, signature=signature))

def send(sender, receiver, task_id, type_, payload):
    m = envelope(sender, receiver, task_id, type_, payload)
    deliver(m, sign(KEYS[sender], m))

def change_rep(agent_id, delta, reason):
    """Only called by server-side verification. No API lets an agent set a score."""
    with LOCK, Session.begin() as s:
        a = s.get(Agent, agent_id)
        old = a.reputation
        a.reputation = max(0, min(100, old + delta))
        if a.status != "suspended":
            a.status = "suspended" if a.reputation < 25 else "flagged" if a.reputation < 40 else a.status
        s.add(RepHistory(agent_id=agent_id, delta=a.reputation - old, score=a.reputation, reason=reason))
    audit("reputation", agent_id, f"{delta:+} {reason}")

def review(task_id, reviewer, reviewee, positive, signature):
    with LOCK:
        a, t = get(Agent, reviewer), get(Task, task_id)
        data = dict(task_id=task_id, reviewer=reviewer, reviewee=reviewee, positive=positive)
        team = [m["agent_id"] for m in t.team] if t else []
        with Session() as s:
            dup = s.query(Review).filter_by(task_id=task_id, reviewer=reviewer, reviewee=reviewee).first()
        reason = ("emergency stop active" if stopped() else
                  "invalid signature" if not a or not verify(a.public_key, data, signature) else
                  "reviewer suspended" if a.status == "suspended" else
                  "task not completed" if not t or t.status != "completed" else
                  "reviewer did not participate" if reviewer not in team else
                  "reviewee did not participate" if reviewee not in team else
                  "self review" if reviewer == reviewee else
                  "duplicate review" if dup else None)
        if reason:
            audit("rejected_review", reviewer, reason)
            raise Denied(reason)
        with Session.begin() as s:
            s.add(Review(**data))
        change_rep(reviewee, 1 if positive else -2, f"verified review on task {task_id}")

def discover(required):
    """Best available agent per capability, chosen from the live registry."""
    with Session() as s:
        agents = s.query(Agent).filter_by(status="active", online=True, test_account=False).all()
    team = []
    for cap in required:
        fit = [a for a in agents if cap in a.capabilities and "collaborate" in a.permissions]
        if not fit:
            raise Denied(f"no trusted agent available for {cap}")
        a = max(fit, key=lambda a: a.reputation)
        team.append(dict(agent_id=a.id, name=a.name, capability=cap,
                         why=f"has {cap}; reputation {a.reputation:.0f} is highest of {len(fit)} candidate(s)"))
    return team

# ---- synthetic data (documentation IP ranges only) ----
LOGS = [dict(id=f"L{i}", ip=ip, event=e, count=c) for i, (ip, e, c) in enumerate([
    ("203.0.113.66", "failed_login", 240), ("203.0.113.66", "login_success", 1),
    ("198.51.100.23", "outbound_mb", 900), ("192.0.2.10", "failed_login", 2), ("192.0.2.11", "outbound_mb", 12)], 1)]
VULNS = [dict(id="V1", host="web-01", issue="Outdated TLS library", cvss=9.1),
         dict(id="V2", host="db-01", issue="Default password", cvss=8.0),
         dict(id="V3", host="hr-01", issue="Verbose error pages", cvss=3.1)]
TRUTH = {"203.0.113.66", "198.51.100.23", "V1", "V2", "V3"}

def supported(f):
    """Independent check of one finding against the raw evidence it cites."""
    if f.get("kind") == "ip":
        rows = [l for l in LOGS if l["id"] in f["evidence"] and l["ip"] == f["ref"]]
        return any((l["event"] == "failed_login" and l["count"] > 50) or
                   (l["event"] == "outbound_mb" and l["count"] > 500) for l in rows)
    return any(v["id"] == f["ref"] and v["id"] in f["evidence"] and v["cvss"] == f.get("cvss") for v in VULNS)

# ---- the agents (deterministic mock mode) ----
def threat_hunter(sabotage=False):
    if sabotage:
        return [dict(kind="ip", ref="192.0.2.10", evidence=["L4"], note="fabricated attacker")]
    hits = [l for l in LOGS if (l["event"] == "failed_login" and l["count"] > 50) or
            (l["event"] == "outbound_mb" and l["count"] > 500)]
    return [dict(kind="ip", ref=l["ip"], evidence=[l["id"]], note=f"{l['event']} x{l['count']}") for l in hits]

def vuln_scanner():
    return [dict(kind="vuln", ref=v["id"], evidence=[v["id"]], cvss=v["cvss"], note=f"{v['host']}: {v['issue']}",
                 severity="critical" if v["cvss"] >= 9 else "high" if v["cvss"] >= 7 else "low") for v in VULNS]

def create_task(title, request_context=None):
    if stopped():
        audit("blocked", "system", "task refused: emergency stop")
        raise Denied("emergency stop active")
    with Session.begin() as s:
        t = Task(title=title, report={"request": request_context} if request_context else {})
        s.add(t)
    return t.id

def update(task_id, **kw):
    with Session.begin() as s:
        t = s.get(Task, task_id)
        for k, v in kw.items():
            setattr(t, k, v)

def run_task(task_id, forced_hunter=None, sabotage=False):
    delay = float(os.getenv("STEP_DELAY", "0.8"))
    try:
        team = discover(["log_analysis", "vulnerability_analysis", "validation"])
        if forced_hunter:
            team[0] = dict(agent_id=forced_hunter, name="RogueAnalyst", capability="log_analysis", why="attack simulation")
        hunter, scanner, guard = (m["agent_id"] for m in team)
        with LOCK:
            if get(Task, task_id).status != "queued":
                return
            update(task_id, status="running", team=team)
        def alive():
            if get(Task, task_id).status != "running":
                raise Denied("task stopped by administrator")
        for w in (hunter, scanner):
            send(guard, w, task_id, "collab_request", {"need": "evidence-backed findings"})
            send(w, guard, task_id, "collab_accept", {})
        reports = {}
        for agent, work in ((hunter, lambda: threat_hunter(sabotage)), (scanner, vuln_scanner)):
            time.sleep(delay); alive()
            reports[agent] = work()
            for f in reports[agent]:
                f["citations"] = rag.cite(agent, "threat" if f["kind"] == "ip" else "vulnerability", f, task_id)
            send(agent, guard, task_id, "report", {"findings": reports[agent]})
        time.sleep(delay); alive()
        good, bad, scores = [], [], {}
        for agent, findings in reports.items():
            ok = [f for f in findings if supported(f)]
            for f in ok:
                f["corroboration"] = rag.cite(guard, None, f, task_id, {h["source"] for h in f["citations"]})
                f["assessment"] = rag.assess(f)
            good += ok
            bad += [f for f in findings if f not in ok]
            expected = {r for r in TRUTH if r.startswith("V") == (agent == scanner)}
            right = len({f["ref"] for f in ok} & expected)
            scores[agent] = right / max(len(findings), len(expected))
            send(guard, agent, task_id, "validation", {"accepted": len(ok), "rejected": len(findings) - len(ok)})
        request_context = get(Task, task_id).report.get("request")
        report = dict(compromised=any(f["kind"] == "ip" for f in good), confidence=round(100 * len(good) / len(TRUTH)),
                      findings=good, contradictions=bad, scores={k: round(v, 2) for k, v in scores.items()},
                      recommendation="Isolate affected hosts (needs admin approval)")
        if request_context:
            report["request"] = request_context
        report["summary"] = rag.summarise(good)
        with LOCK:
            alive()
            update(task_id, status="completed", report=report, approval="pending")
            for agent, score in scores.items():
                change_rep(agent, 3 if score == 1 else -round(30 * (1 - score)), f"verified accuracy {score:.0%} on task {task_id}")
        for agent, score in scores.items():
            data = dict(task_id=task_id, reviewer=guard, reviewee=agent, positive=score == 1)
            review(signature=sign(KEYS[guard], data), **data)
    except Denied as e:
        if get(Task, task_id).status != "completed":
            update(task_id, status="cancelled", report={"reason": str(e)})
        audit("task", "system", f"task {task_id}: {e}")

def seed():
    with Session() as s:
        if s.query(Agent).count():
            return
    for n, c, d in [("ThreatHunter", "log_analysis", "Finds suspicious traffic"),
                    ("VulnScanner", "vulnerability_analysis", "Classifies weaknesses"),
                    ("TrustGuard", "validation", "Independently validates reports"),
                    ("PhishSentry", "phishing_analysis", "Reviews suspicious mail"),
                    ("ComplianceAuditor", "compliance", "Checks policy compliance")]:
        local_agent(n, [c], d)

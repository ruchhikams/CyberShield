import hashlib, os, secrets, threading, time, jwt
from pathlib import Path
from fastapi import FastAPI, Depends, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from .db import Account, Session
from .core import *

app = FastAPI(title="CyberShield")
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
SECRET = os.getenv("JWT_SECRET") or secrets.token_hex(32)
PASSWORD = os.getenv("ADMIN_PASSWORD", "cybershield-demo")
seed()
rag.seed()

@app.exception_handler(Denied)
def denied(_, e):
    return JSONResponse({"detail": str(e)}, 403)

def token_claims(authorization: str, error_message: str):
    try:
        return jwt.decode(authorization.removeprefix("Bearer "), SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, error_message)

def is_admin_claim(claims: dict) -> bool:
    if claims.get("role") == "admin":
        return True
    subject = claims.get("sub")
    if subject == "admin":
        return claims.get("role", "admin") == "admin"
    if not isinstance(subject, str):
        return False
    with Session() as session:
        return session.get(Account, subject) is not None

def admin(authorization: str = Header("")):
    claims = token_claims(authorization, "admin login required")
    if not is_admin_claim(claims):
        raise HTTPException(403, "Admin access required.")

def member_or_admin(authorization: str = Header("")):
    claims = token_claims(authorization, "sign in required")
    subject, role = claims.get("sub"), claims.get("role")
    if is_admin_claim(claims) or (isinstance(subject, str) and subject != "admin" and role in {"member", "read_only"}):
        return claims
    raise HTTPException(403, "Member access required.")

class Login(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=128)
class Signup(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern="^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
class NewAgent(BaseModel):
    name: str = Field(max_length=40); owner: str; description: str; capabilities: list[str]
    public_key: str; proof: str
class Signed(BaseModel):
    message: dict; signature: str
class NewReview(BaseModel):
    task_id: int; reviewer: str; reviewee: str; positive: bool; signature: str
class NewTask(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    network_log: str = Field(default="", max_length=20000)
    scenario: str = Field(default="", max_length=80)

PASSWORD_ITERATIONS = 600_000

def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"

def password_matches(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError):
        return False
    return secrets.compare_digest(digest.hex(), digest_hex)

def issue_token(username: str, role: str) -> str:
    return jwt.encode({"sub": username, "role": role, "exp": time.time() + 28800}, SECRET, "HS256")

@app.post("/api/signup", status_code=201)
def signup(b: Signup):
    username = b.username.strip().lower()
    if username == "admin":
        raise HTTPException(409, "That username is reserved.")
    try:
        with Session.begin() as session:
            if session.get(Account, username):
                raise HTTPException(409, "That username is already in use.")
            session.add(Account(username=username, password_hash=password_hash(b.password)))
    except IntegrityError:
        raise HTTPException(409, "That username is already in use.")
    audit("signup", username, "admin account created")
    return {"token": issue_token(username, "admin"), "username": username, "role": "admin"}

@app.post("/api/login")
def login(b: Login):
    username = b.username.strip().lower()
    if username == "admin":
        if not secrets.compare_digest(b.password.encode(), PASSWORD.encode()):
            audit("login_failed", username, "bad credentials")
            raise HTTPException(401, "bad credentials")
        return {"token": issue_token("admin", "admin"), "username": "admin", "role": "admin"}
    with Session() as session:
        account = session.get(Account, username)
    if not account or not password_matches(b.password, account.password_hash):
        audit("login_failed", username, "bad credentials")
        raise HTTPException(401, "bad credentials")
    return {"token": issue_token(username, "admin"), "username": username, "role": "admin"}

@app.get("/api/session")
def current_session(claims: dict = Depends(member_or_admin)):
    role = "admin" if is_admin_claim(claims) else "member"
    return {"username": claims["sub"], "role": role}

@app.post("/api/agents")
def add_agent(b: NewAgent):
    data = b.model_dump(exclude={"proof"})
    if stopped() or not verify(b.public_key, data, b.proof):
        raise Denied("registration refused: stopped or no proof of key ownership")
    return register(**data).dict()

def rows(model, limit=200):
    with Session() as s:
        key = model.__table__.primary_key.columns.values()[0]
        order = model.created if model is Agent else key.desc()
        return [r.dict() for r in s.query(model).order_by(order).limit(limit)]

@app.get("/api/state")
def state():
    return dict(stopped=stopped(), agents=rows(Agent), tasks=rows(Task, 30), messages=rows(Message, 40),
                reviews=rows(Review, 30), docs=rows(rag.Doc), retrievals=rows(rag.Retrieval, 40),
                chunks=rag.index.count(), embedder=rag.EMBEDDER, history=rows(RepHistory, 60), audit=rows(Audit, 60))

@app.get("/api/agents/{aid}")
def profile(aid: str):
    a = get(Agent, aid)
    if not a:
        raise HTTPException(404, "no such agent")
    return dict(a.dict(), history=[h for h in rows(RepHistory, 500) if h["agent_id"] == aid],
                tasks=[t for t in rows(Task) if any(m["agent_id"] == aid for m in t["team"])])

@app.get("/api/discover")
def find(capability: str):
    return discover([capability])

@app.post("/api/messages")
def message(b: Signed):
    if set(b.message) != {"sender", "receiver", "task_id", "type", "payload", "timestamp", "nonce"}:
        raise HTTPException(422, "bad envelope")
    deliver(b.message, b.signature)
    return {"ok": True}

@app.post("/api/reviews")
def add_review(b: NewReview):
    review(**b.model_dump())
    return {"ok": True}

@app.post("/api/tasks", dependencies=[Depends(member_or_admin)])
def task(b: NewTask):
    context = b.model_dump(exclude={"title"}, exclude_defaults=True)
    tid = create_task(b.title, context)
    threading.Thread(target=run_task, args=(tid,), daemon=True).start()
    return {"task_id": tid}

def attempt(fn):
    try:
        fn(); return "ACCEPTED"
    except Denied as e:
        return f"rejected: {e}"

@app.post("/api/attacks/{kind}", dependencies=[Depends(member_or_admin)])
def attack(kind: str):
    if stopped():
        raise Denied("emergency stop active")
    if kind not in ("impersonation", "fake_reviews", "bad_work"):
        raise HTTPException(404, "unknown attack")
    start = rows(Audit, 1)[0]["id"]
    agents = {a["name"]: a for a in reversed(rows(Agent)) if not a["test_account"]}
    if kind == "impersonation":
        victim, guard = agents["ThreatHunter"]["id"], agents["TrustGuard"]["id"]
        bad = local_agent("Impostor", ["log_analysis"], test=True)
        target, detect = victim, "Ed25519 verification with the registered key, plus one-time nonces"
        before = get(Agent, target).reputation
        forged = envelope(victim, guard, 0, "report", {"findings": []})
        real = envelope(victim, guard, 0, "heartbeat", {})
        sig = sign(KEYS[victim], real); deliver(real, sig)
        steps = {"forged message as ThreatHunter": attempt(lambda: deliver(forged, sign(KEYS[bad.id], forged))),
                 "replay of a genuine message": attempt(lambda: deliver(real, sig))}
        change_rep(bad.id, -30, "attempted impersonation")
        success = "ACCEPTED" in steps.values()
    elif kind == "fake_reviews":
        tid = create_task("Fake-review baseline"); run_task(tid)
        t = get(Task, tid)
        if t.status != "completed":
            raise Denied("baseline task did not complete")
        target, guard = t.team[0]["agent_id"], t.team[2]["agent_id"]
        detect = "participation, completion and one-review-per-task checks"
        before = get(Agent, target).reputation
        def post(who):
            d = dict(task_id=tid, reviewer=who, reviewee=target, positive=True)
            review(signature=sign(KEYS[who], d), **d)
        steps = {}
        for i in range(3):
            sybil = local_agent(f"Sybil-{i+1}", [], test=True)
            steps[sybil.name] = attempt(lambda: post(sybil.id))
            change_rep(sybil.id, -15, "fraudulent review")
        steps["duplicate from a real participant"] = attempt(lambda: post(guard))
        steps["self review"] = attempt(lambda: post(target))
        success = "ACCEPTED" in steps.values()
    else:
        rogue = local_agent("RogueAnalyst", ["log_analysis"], test=True)
        target, detect = rogue.id, "TrustGuard re-checks cited evidence; score against synthetic ground truth"
        before = rogue.reputation
        tid = create_task("Bad-work simulation")
        run_task(tid, forced_hunter=rogue.id, sabotage=True)
        r = get(Task, tid).report
        steps = {"fabricated findings submitted": "yes",
                 "findings TrustGuard rejected": str(len(r.get("contradictions", [])))}
        success = not r.get("contradictions")
    after = get(Agent, target)
    audit("attack", kind, "succeeded" if success else "failed")
    return dict(attack=kind, behaviour=steps, detection=detect, succeeded=success,
                reputation=dict(agent=after.name, before=before, after=after.reputation, status=after.status),
                log=[x for x in rows(Audit, 60) if x["id"] > start][::-1])

@app.post("/api/admin/stop/{on}", dependencies=[Depends(admin)])
def stop(on: int):
    with LOCK:
        with Session.begin() as s:
            s.merge(Control(key="stop", value="1" if on else "0"))
            if on:
                for t in s.query(Task).filter(Task.status.in_(["queued", "running"])):
                    t.status = "cancelled"
    audit("admin", "admin", "EMERGENCY STOP" if on else "resumed")
    return {"stopped": bool(on)}

@app.post("/api/admin/agents/{aid}/{action}", dependencies=[Depends(admin)])
def moderate(aid: str, action: str):
    if action not in ("pause", "resume", "suspend", "reactivate") or not get(Agent, aid):
        raise HTTPException(404)
    with LOCK, Session.begin() as s:
        a = s.get(Agent, aid)
        if action == "pause":
            a.online = False
        elif action == "resume":
            a.online = True
        elif action == "suspend":
            a.status = "suspended"
        else:
            a.status = "active"
            a.online = True
    audit("admin", "admin", f"{action} {aid}")
    return {"ok": True}

@app.post("/api/admin/tasks/{tid}/{decision}", dependencies=[Depends(admin)])
def decide(tid: int, decision: str):
    t = get(Task, tid)
    if stopped() or not t or t.approval != "pending" or decision not in ("approved", "rejected"):
        raise Denied("nothing to decide, or stopped")
    update(tid, approval=decision)
    if decision == "approved":
        rag.publish(tid, t.report["findings"])
    audit("admin", "admin", f"task {tid} action {decision}")
    return {"ok": True}

class NewDoc(BaseModel):
    name: str = Field(max_length=80); category: str = Field(pattern="^(threat|vulnerability)$")
    text: str = Field(min_length=20, max_length=200_000)

@app.post("/api/docs", dependencies=[Depends(admin)])
def upload(b: NewDoc):
    if stopped():
        raise Denied("emergency stop active")
    d = rag.ingest(b.name, b.category, b.text)
    audit("document", "admin", f"{d.name}: {d.status}")
    return {"id": d.id, "status": d.status}

@app.post("/api/docs/{doc_id}/{action}", dependencies=[Depends(admin)])
def review_doc(doc_id: int, action: str):
    if stopped() or action not in ("approve", "reject") or not rag.decide(doc_id, action == "approve"):
        raise Denied("only a pending document can be decided, and not during a stop")
    audit("document", "admin", f"{action} document {doc_id}")
    return {"ok": True}

@app.get("/api/search")
def vector_search(q: str):
    return rag.search(q[:300])

@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "static/index.html")

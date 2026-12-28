"""Persistence: SQLite through SQLAlchemy."""
import os, time
from sqlalchemy import create_engine, JSON, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column as col, sessionmaker

engine = create_engine(os.getenv("DB_URL", "sqlite:///cybershield.db"), connect_args={"check_same_thread": False})
Session = sessionmaker(engine, expire_on_commit=False)

class Base(DeclarativeBase):
    def dict(self):
        return {c.name: getattr(self, c.name) for c in self.__table__.columns}

class Account(Base):
    __tablename__ = "accounts"
    username: Mapped[str] = col(primary_key=True)
    password_hash: Mapped[str]
    created: Mapped[float] = col(default=time.time)

class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = col(primary_key=True)
    name: Mapped[str]; owner: Mapped[str]; description: Mapped[str]
    capabilities: Mapped[list] = col(JSON); permissions: Mapped[list] = col(JSON)
    public_key: Mapped[str]
    reputation: Mapped[float] = col(default=50)
    status: Mapped[str] = col(default="active")  # active | flagged | suspended
    online: Mapped[bool] = col(default=True)
    test_account: Mapped[bool] = col(default=False)
    created: Mapped[float] = col(default=time.time)

class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[int] = col(primary_key=True)
    title: Mapped[str]
    status: Mapped[str] = col(default="queued")
    team: Mapped[list] = col(JSON, default=list)   # collaborations + why chosen
    report: Mapped[dict] = col(JSON, default=dict)
    approval: Mapped[str] = col(default="none")    # none|pending|approved|rejected

class Message(Base):
    __tablename__ = "messages"
    id: Mapped[int] = col(primary_key=True)
    sender: Mapped[str]; receiver: Mapped[str]; task_id: Mapped[int]; type: Mapped[str]
    payload: Mapped[dict] = col(JSON)
    timestamp: Mapped[float]; nonce: Mapped[str] = col(unique=True); signature: Mapped[str]

class Review(Base):
    __tablename__ = "reviews"
    __table_args__ = (UniqueConstraint("task_id", "reviewer", "reviewee"),)
    id: Mapped[int] = col(primary_key=True)
    task_id: Mapped[int]; reviewer: Mapped[str]; reviewee: Mapped[str]; positive: Mapped[bool]

class RepHistory(Base):
    __tablename__ = "reputation_history"
    id: Mapped[int] = col(primary_key=True)
    agent_id: Mapped[str]; delta: Mapped[float]; score: Mapped[float]; reason: Mapped[str]
    ts: Mapped[float] = col(default=time.time)

class Audit(Base):
    """Hash-chained log: editing an old row breaks every later hash."""
    __tablename__ = "audit_logs"
    id: Mapped[int] = col(primary_key=True)
    kind: Mapped[str]; actor: Mapped[str]; detail: Mapped[str]; ts: Mapped[float]
    prev: Mapped[str]; hash: Mapped[str]

class Control(Base):
    __tablename__ = "control"
    key: Mapped[str] = col(primary_key=True)
    value: Mapped[str]

Base.metadata.create_all(engine)

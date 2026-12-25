"""AccessPilot — Identity & Access Governance Platform (Read-only Review)."""
import csv
import io
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, DateTime, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

DB_URL = os.getenv("DATABASE_URL", "sqlite:///./accesspilot.db")
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {}, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()

SOD_CONFLICTS = [({"finance_approver", "payment_creator"}, "Can both create and approve payments")]


class IdentityRecord(Base):
    __tablename__ = "identities"
    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, nullable=False)
    department = Column(String(80), nullable=False)
    roles = Column(String(255), nullable=False)  # comma-separated
    is_privileged = Column(Boolean, default=False, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=False)
    review_status = Column(String(24), default="pending", nullable=False)  # pending, certified, revoke_requested


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _seed(db: Session):
    if db.query(IdentityRecord).count() > 0:
        return
    now = datetime.now(timezone.utc)
    db.add_all([
        IdentityRecord(username="alice.ops", department="Infrastructure", roles="admin,cloud_ops", is_privileged=True, last_login_at=now - timedelta(days=120)),
        IdentityRecord(username="bob.fin", department="Finance", roles="finance_approver,payment_creator", is_privileged=True, last_login_at=now - timedelta(days=3)),
        IdentityRecord(username="carol.dev", department="Engineering", roles="developer,repo_read", is_privileged=False, last_login_at=now - timedelta(days=1)),
    ])
    db.commit()


_s = SessionLocal()
try:
    _seed(_s)
finally:
    _s.close()

app = FastAPI(title="AccessPilot API", version="1.0.0")
UI_PATH = Path(__file__).parent / "ui.html"


class ReviewDecision(BaseModel):
    review_status: str


def _analyze(u: IdentityRecord):
    role_set = {r.strip().lower() for r in u.roles.split(",") if r.strip()}
    last = u.last_login_at if u.last_login_at.tzinfo else u.last_login_at.replace(tzinfo=timezone.utc)
    dormant_days = (datetime.now(timezone.utc) - last).days
    findings = []
    if u.is_privileged and dormant_days >= 90:
        findings.append(f"Dormant privileged account ({dormant_days}d inactive)")
    for pair, reason in SOD_CONFLICTS:
        if pair.issubset(role_set):
            findings.append(f"SoD conflict: {reason}")
    return {
        "id": u.id, "username": u.username, "department": u.department,
        "roles": sorted(role_set), "is_privileged": u.is_privileged,
        "dormant_days": dormant_days, "findings": findings, "review_status": u.review_status,
    }


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "AccessPilot", "version": "1.0.0"}


@app.get("/api/identities")
def list_identities(db: Session = Depends(get_db)):
    return [_analyze(u) for u in db.query(IdentityRecord).all()]


@app.patch("/api/identities/{uid}/review")
def set_review(uid: int, payload: ReviewDecision, db: Session = Depends(get_db)):
    if payload.review_status not in {"pending", "certified", "revoke_requested"}:
        raise HTTPException(status_code=400, detail="Invalid review status")
    u = db.query(IdentityRecord).filter(IdentityRecord.id == uid).first()
    if not u:
        raise HTTPException(status_code=404, detail="Identity not found")
    u.review_status = payload.review_status
    db.commit()
    return _analyze(u)


@app.get("/api/reports/access-review.csv", response_class=PlainTextResponse)
def export_csv(db: Session = Depends(get_db)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["username", "department", "roles", "privileged", "dormant_days", "findings", "review_status"])
    for item in (_analyze(u) for u in db.query(IdentityRecord).all()):
        w.writerow([item["username"], item["department"], ";".join(item["roles"]), item["is_privileged"], item["dormant_days"], "; ".join(item["findings"]), item["review_status"]])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv")

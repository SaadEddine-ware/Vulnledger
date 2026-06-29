import asyncio
from fastapi import FastAPI, Depends, HTTPException, Request, Form, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from pathlib import Path
from datetime import datetime, timezone, timedelta
import os, csv, io

# ── Load .env before any app modules read it ──
_env_path = Path(__file__).parent.parent / ".env"
if _env_path.exists():
    for _line in _env_path.read_text().splitlines():
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k, _v)

from .database import init_db, get_db, SessionLocal, User, Project, Scan, Vulnerability, ScanSchedule, AlertConfig, AlertDigest, Policy, Team, TeamMember, AuditLog, CustomRole, ApiKey, DataRetention, PasswordResetToken
from .auth import hash_password, verify_password, create_access_token, decode_token, get_current_user, require_user
from fastapi.responses import PlainTextResponse, FileResponse
from .scan_engine import scan_project
from . import payments
from .payments import stripe
from .pricing_config import get_pricing_context
from .email import send_critical_vuln_alert
from .ratelimit import RateLimiter
from . import analytics
import secrets

BASE_URL = os.environ.get("VULNLEDGER_BASE_URL", "http://localhost:8000")
SECURE_COOKIE = BASE_URL.startswith("https://")

UPLOAD_BASE_DIR = Path(os.environ.get("VULNLEDGER_UPLOAD_DIR", "/var/vulnledger/uploads"))

def validate_project_path(path_str: str, user_id: int, require_exists: bool = False) -> str:
    """Validate that path resolves within UPLOAD_BASE_DIR.

    Returns the resolved absolute path string. Raises HTTPException(400) on violation.
    """
    scoped = UPLOAD_BASE_DIR.resolve()
    target = Path(path_str).expanduser().resolve()
    try:
        target.relative_to(scoped)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Path must be within ({scoped})",
        )
    if require_exists and not target.exists():
        raise HTTPException(status_code=400, detail=f"Path does not exist: {target}")
    return str(target)

login_limiter = RateLimiter(max_requests=10, window_seconds=60)
register_limiter = RateLimiter(max_requests=5, window_seconds=60)
forgot_limiter = RateLimiter(max_requests=3, window_seconds=300)
scan_limiter = RateLimiter(max_requests=10, window_seconds=60)
webhook_limiter = RateLimiter(max_requests=20, window_seconds=60)
apikey_limiter = RateLimiter(max_requests=5, window_seconds=60)

import logging, time

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", force=True)
timing_log = logging.getLogger("vulnledger.timing")

app = FastAPI(title="VulnLedger", version="0.2.0")


@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    elapsed = int((time.perf_counter() - start) * 1000)
    timing_log.info(f"{request.method} {request.url.path} {response.status_code} {elapsed}ms")
    return response


static_dir = Path(__file__).parent / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

templates_dir = Path(__file__).parent / "templates"
templates_dir.mkdir(exist_ok=True)
templates = Jinja2Templates(directory=str(templates_dir))
templates.env.globals["posthog_key"] = os.environ.get("POSTHOG_API_KEY", "")


@app.on_event("startup")
async def startup():
    init_db()
    asyncio.create_task(_scan_scheduler())


async def _scan_scheduler():
    while True:
        try:
            await asyncio.sleep(60)
            db = SessionLocal()
            try:
                now = datetime.now(timezone.utc)
                due = db.query(ScanSchedule).filter(
                    ScanSchedule.enabled == 1,
                    ScanSchedule.next_run_at <= now,
                ).all()
                for schedule in due:
                    project = db.query(Project).filter(Project.id == schedule.project_id).first()
                    if not project or not project.local_path:
                        schedule.enabled = 0
                        db.commit()
                        continue

                    new_scan = Scan(project_id=schedule.project_id, user_id=schedule.user_id, status="running")
                    db.add(new_scan)
                    db.commit()
                    db.refresh(new_scan)

                    def _run(sid, path, pid, uid):
                        db2 = SessionLocal()
                        try:
                            result = scan_project(path)
                            scan_row = db2.query(Scan).filter(Scan.id == sid).first()
                            if not scan_row:
                                return
                            if result.get("error"):
                                scan_row.status = "failed"
                                scan_row.error_message = result["error"]
                            else:
                                scan_row.status = "completed"
                                scan_row.component_count = result.get("component_count", 0)
                                scan_row.vuln_critical = result["summary"].get("critical", 0)
                                scan_row.vuln_high = result["summary"].get("high", 0)
                                scan_row.vuln_medium = result["summary"].get("medium", 0)
                                scan_row.vuln_low = result["summary"].get("low", 0)
                                scan_row.vuln_unknown = result["summary"].get("unknown", 0)
                                scan_row.total_vulnerabilities = sum(result["summary"].values())
                                scan_row.sbom_json = result.get("sbom")
                                scan_row.vuln_json = result
                                for cve in result.get("cve_details", []):
                                    db2.add(Vulnerability(
                                        scan_id=sid, project_id=pid, user_id=uid,
                                        cve_id=cve["cve_id"], severity=cve["severity"].lower(),
                                        package_name=cve["package_name"],
                                        installed_version=cve["installed_version"],
                                        fixed_version=cve["fixed_version"],
                                        description=cve["description"], url=cve["url"],
                                    ))
                                proj = db2.query(Project).filter(Project.id == pid).first()
                                if proj:
                                    proj.updated_at = datetime.now(timezone.utc)
                            db2.commit()
                        except Exception as e:
                            db2.query(Scan).filter(Scan.id == sid).update(
                                {"status": "failed", "error_message": str(e)[:500]}
                            )
                            db2.commit()
                        finally:
                            db2.close()

                    loop = asyncio.get_event_loop()
                    loop.run_in_executor(None, _run, new_scan.id, project.local_path, project.id, schedule.user_id)

                    intervals = {"daily": 1, "weekly": 7, "monthly": 30}
                    days = intervals.get(schedule.interval, 1)
                    schedule.next_run_at = now + timedelta(days=days)
                    db.commit()

                # ── Send daily/weekly digests ──
                digest_users = db.query(AlertConfig.user_id).filter(
                    AlertConfig.enabled == 1,
                    AlertConfig.digest.in_(["daily", "weekly"]),
                ).all()
                for (uid,) in digest_users:
                    user_row = db.query(User).filter(User.id == uid).first()
                    cfg = db.query(AlertConfig).filter(AlertConfig.user_id == uid).first()
                    if not user_row or not cfg or not user_row.email:
                        continue
                    since = now - timedelta(days=1 if cfg.digest == "daily" else 7)
                    items = db.query(AlertDigest).filter(
                        AlertDigest.user_id == uid,
                        AlertDigest.created_at >= since,
                    ).all()
                    if not items:
                        continue
                    total = sum(i.cve_count for i in items)
                    subject = f"[VulnLedger] {cfg.digest.capitalize()} digest: {len(items)} projects affected, {total} vulns"
                    body = f"<h2>{cfg.digest.capitalize()} Vulnerability Digest</h2><ul>"
                    for i in items:
                        proj = db.query(Project).filter(Project.id == i.project_id).first()
                        pname = proj.name if proj else f"Project #{i.project_id}"
                        body += f"<li>{pname}: {i.cve_count} vulns (severity: {i.severity})</li>"
                    body += "</ul>"
                    from .email import send_email
                    sent = send_email(user_row.email, subject, body)
                    # Also send digest to Slack if configured
                    if cfg.slack_webhook_url:
                        from .slack import send_slack_alert
                        sev_text = "critical" if any(i.severity == "critical" for i in items) else "high"
                        send_slack_alert(
                            webhook_url=cfg.slack_webhook_url,
                            project_name=f"{cfg.digest.capitalize()} Digest",
                            vuln_count=total,
                            project_url=os.environ.get("VULNLEDGER_BASE_URL", "http://localhost:8000"),
                            severity=sev_text,
                        )
                    if sent:
                        db.query(AlertDigest).filter(
                            AlertDigest.user_id == uid,
                            AlertDigest.created_at >= since,
                        ).delete()
                        db.commit()
                # ── Data retention cleanup ──
                _retention_cleanup()
            except Exception as e:
                print(f"[scheduler] error: {e}")
            finally:
                db.close()
        except Exception as e:
            print(f"[scheduler] loop error: {e}")
            await asyncio.sleep(60)


@app.exception_handler(404)
async def not_found(request: Request, exc):
    return templates.TemplateResponse("404.html", {"request": request}, status_code=404)


@app.exception_handler(500)
async def server_error(request: Request, exc):
    return templates.TemplateResponse("500.html", {"request": request}, status_code=500)


# ==================== AUTH ROUTES ====================

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse("register.html", {"request": request, "user": user})


@app.post("/register")
async def register(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
    db: Session = Depends(get_db),
    _: None = Depends(register_limiter),
):
    if not email or "@" not in email:
        return templates.TemplateResponse(
            "register.html", {"request": request, "error": "Invalid email address", "user": None}
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            "register.html", {"request": request, "error": "Password must be at least 6 characters", "user": None}
        )
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        return templates.TemplateResponse(
            "register.html", {"request": request, "error": "Email already registered", "user": None}
        )
    user = User(
        email=email,
        hashed_password=hash_password(password),
        full_name=full_name or None,
        tier="free",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    analytics.track_signup(str(user.id), user.email)
    token = create_access_token(user.id)
    response = RedirectResponse(url="/onboarding", status_code=303)
    response.set_cookie(key="session", value=token, httponly=True, secure=SECURE_COOKIE, samesite="lax", max_age=30*24*3600)
    return response


@app.get("/onboarding", response_class=HTMLResponse)
async def onboarding_page(request: Request, user: User = Depends(require_user)):
    return templates.TemplateResponse("onboarding.html", {"request": request, "user": user})


@app.post("/onboarding/complete")
async def onboarding_complete(user: User = Depends(require_user), db: Session = Depends(get_db)):
    user.onboarding_done = 1
    db.commit()
    analytics.track_onboarding_complete(str(user.id))
    return RedirectResponse(url="/", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse("login.html", {"request": request, "user": user})


@app.post("/login")
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
    _: None = Depends(login_limiter),
):
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(password, user.hashed_password):
        return templates.TemplateResponse(
            "login.html", {"request": request, "error": "Invalid email or password", "user": None}
        )
    if not user.is_active:
        return templates.TemplateResponse(
            "login.html", {"request": request, "error": "Account is disabled", "user": None}
        )
    analytics.track_login(str(user.id))
    token = create_access_token(user.id)
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(key="session", value=token, httponly=True, secure=SECURE_COOKIE, samesite="lax", max_age=30*24*3600)
    return response


@app.get("/logout")
async def logout():
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(key="session")
    return response


@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, user: User = Depends(require_user)):
    return templates.TemplateResponse("profile.html", {"request": request, "user": user})


@app.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request, user: User = Depends(get_current_user)):
    return templates.TemplateResponse("forgot_password.html", {"request": request, "user": user})


@app.post("/forgot-password")
async def forgot_password(
    request: Request,
    email: str = Form(...),
    db: Session = Depends(get_db),
    _: None = Depends(forgot_limiter),
):
    user = db.query(User).filter(User.email == email).first()
    if not user:
        return templates.TemplateResponse(
            "forgot_password.html",
            {"request": request, "error": "No account found with that email", "user": None},
        )
    import secrets
    from datetime import datetime, timezone, timedelta
    token = secrets.token_urlsafe(48)
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    reset_entry = PasswordResetToken(user_id=user.id, token=token, expires_at=expires)
    db.add(reset_entry)
    db.commit()
    reset_link = f"{BASE_URL}/reset-password/{token}"
    from .email import send_email
    send_email(
        to_email=email,
        subject="Reset your VulnLedger password",
        content=f"""
        <h2>Password Reset</h2>
        <p>Click the link below to reset your password. This link expires in 1 hour.</p>
        <p><a href="{reset_link}" style="background:#22C55E;color:#000;padding:10px 20px;text-decoration:none;border-radius:6px;display:inline-block;">Reset Password</a></p>
        <p style="color:#888;font-size:0.85em;">If you didn't request this, you can safely ignore this email.</p>
        <hr><p style="color:#888;font-size:0.8em;">VulnLedger - SBOM Compliance</p>
        """,
    )
    return templates.TemplateResponse(
        "forgot_password.html",
        {"request": request, "sent": True, "user": None},
    )


@app.get("/reset-password/{token}", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str, db: Session = Depends(get_db)):
    entry = db.query(PasswordResetToken).filter(
        PasswordResetToken.token == token,
        PasswordResetToken.used == 0,
        PasswordResetToken.expires_at > datetime.now(timezone.utc),
    ).first()
    if not entry:
        return templates.TemplateResponse(
            "reset_password.html",
            {"request": request, "expired": True, "token": token, "user": None},
        )
    return templates.TemplateResponse(
        "reset_password.html",
        {"request": request, "token": token, "user": None},
    )


@app.post("/reset-password/{token}")
async def reset_password(
    request: Request,
    token: str,
    password: str = Form(...),
    confirm: str = Form(...),
    db: Session = Depends(get_db),
):
    if password != confirm:
        return templates.TemplateResponse(
            "reset_password.html",
            {"request": request, "error": "Passwords do not match", "token": token, "user": None},
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            "reset_password.html",
            {"request": request, "error": "Password must be at least 6 characters", "token": token, "user": None},
        )
    entry = db.query(PasswordResetToken).filter(
        PasswordResetToken.token == token,
        PasswordResetToken.used == 0,
        PasswordResetToken.expires_at > datetime.now(timezone.utc),
    ).first()
    if not entry:
        return templates.TemplateResponse(
            "reset_password.html",
            {"request": request, "expired": True, "token": token, "user": None},
        )
    user = db.query(User).filter(User.id == entry.user_id).first()
    if not user:
        return templates.TemplateResponse(
            "reset_password.html",
            {"request": request, "error": "User not found", "token": token, "user": None},
        )
    from app.auth import hash_password
    user.hashed_password = hash_password(password)
    entry.used = 1
    db.commit()
    response = RedirectResponse(url="/login", status_code=303)
    return response


# ==================== ALERT SETTINGS ====================

@app.get("/alerts/settings", response_class=HTMLResponse)
async def alert_settings_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    config = db.query(AlertConfig).filter(AlertConfig.user_id == user.id).first()
    if not config:
        config = AlertConfig(user_id=user.id)
        db.add(config)
        db.commit()
        db.refresh(config)
    return templates.TemplateResponse("alert_settings.html", {"request": request, "user": user, "config": config})


@app.post("/alerts/settings")
async def alert_settings_save(
    request: Request,
    enabled: int = Form(1),
    min_severity: str = Form("critical"),
    digest: str = Form("instant"),
    slack_webhook_url: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    config = db.query(AlertConfig).filter(AlertConfig.user_id == user.id).first()
    if not config:
        config = AlertConfig(user_id=user.id)
        db.add(config)
    config.enabled = enabled
    config.min_severity = min_severity
    config.digest = digest
    config.slack_webhook_url = slack_webhook_url or None
    db.commit()
    return RedirectResponse(url="/alerts/settings", status_code=303)


# ==================== POLICIES ====================

@app.get("/policies", response_class=HTMLResponse)
async def policies_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    policies = db.query(Policy).filter(Policy.user_id == user.id).order_by(Policy.created_at.desc()).all()
    projects = {p.id: p.name for p in db.query(Project).filter(Project.user_id == user.id).all()}
    return templates.TemplateResponse("policies.html", {"request": request, "user": user, "policies": policies, "projects": projects})


@app.post("/api/policies")
async def create_policy(
    name: str = Form(...),
    project_id: int = Form(0),
    severity: str = Form("critical"),
    min_count: int = Form(1),
    action: str = Form("alert"),
    enabled: int = Form(1),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    policy = Policy(
        user_id=user.id,
        project_id=project_id if project_id > 0 else None,
        name=name,
        conditions={"severity": severity, "min_count": min_count},
        action=action,
        enabled=enabled,
    )
    db.add(policy)
    db.commit()
    return RedirectResponse(url="/policies", status_code=303)


@app.post("/api/policies/{policy_id}/toggle")
async def toggle_policy(policy_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    policy = db.query(Policy).filter(Policy.id == policy_id, Policy.user_id == user.id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    policy.enabled = 0 if policy.enabled else 1
    db.commit()
    return RedirectResponse(url="/policies", status_code=303)


@app.post("/api/policies/{policy_id}/delete")
async def delete_policy(policy_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    policy = db.query(Policy).filter(Policy.id == policy_id, Policy.user_id == user.id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    db.delete(policy)
    db.commit()
    return RedirectResponse(url="/policies", status_code=303)


# ==================== CI/CD ====================

@app.get("/ci-cd-setup", response_class=HTMLResponse)
async def cicd_setup_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    projects = db.query(Project).filter(Project.user_id == user.id).all()
    return templates.TemplateResponse("cicd_setup.html", {"request": request, "user": user, "projects": projects})


@app.get("/api/cicd/{project_id}/check")
async def cicd_check(
    project_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id, Project.user_id == user.id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    latest_scan = db.query(Scan).filter(
        Scan.project_id == project_id, Scan.status == "completed"
    ).order_by(Scan.created_at.desc()).first()
    if not latest_scan:
        return {"status": "pass", "reason": "No scan data"}

    policies = db.query(Policy).filter(
        Policy.user_id == user.id,
        Policy.enabled == 1,
    ).all()

    failures = []
    total_critical = latest_scan.vuln_critical or 0
    total_high = latest_scan.vuln_high or 0

    for p in policies:
        if p.action != "fail_build":
            continue
        sev = p.conditions.get("severity", "critical")
        min_count = p.conditions.get("min_count", 1)
        actual = total_critical if sev == "critical" else total_high if sev == "high" else 0
        if actual >= min_count:
            failures.append({"policy": p.name, "severity": sev, "found": actual, "min": min_count})

    if failures:
        return {"status": "fail", "failures": failures}
    return {"status": "pass", "summary": {"critical": total_critical, "high": total_high}}


# ==================== TEAM HELPERS ====================

def _check_team_member(db: Session, team_id: int, user_id: int, roles: list = None) -> TeamMember:
    membership = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == user_id,
        TeamMember.accepted_at != None,
    ).first()
    if not membership:
        raise HTTPException(status_code=403, detail="Not a team member")
    if roles and membership.role not in roles:
        raise HTTPException(status_code=403, detail=f"Requires one of roles: {', '.join(roles)}")
    return membership


def _audit_log(db: Session, team_id: int, user_id: int, action: str, resource_type: str = None, resource_id: int = None, details: dict = None):
    log = AuditLog(team_id=team_id, user_id=user_id, action=action, resource_type=resource_type, resource_id=resource_id, details=details)
    db.add(log)
    db.commit()


def _team_projects_query(db: Session, team_id: int):
    return db.query(Project).filter(Project.team_id == team_id).order_by(Project.updated_at.desc())


def _resolve_project(db: Session, project_id: int, user_id: int):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    if project.user_id == user_id:
        return project
    if project.team_id:
        membership = db.query(TeamMember).filter(
            TeamMember.team_id == project.team_id,
            TeamMember.user_id == user_id,
            TeamMember.accepted_at != None,
        ).first()
        if membership:
            return project
    raise HTTPException(status_code=404, detail="Project not found")


# ==================== TEAM ROUTES ====================

@app.get("/teams/create", response_class=HTMLResponse)
async def create_team_page(request: Request, user: User = Depends(require_user)):
    return templates.TemplateResponse("team_create.html", {"request": request, "user": user})


@app.post("/api/teams")
async def create_team(
    request: Request,
    name: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    if user.tier == "free":
        return templates.TemplateResponse("team_create.html", {"request": request, "user": user, "error": "Teams require Pro or higher. Upgrade at /pricing"})

    team = Team(name=name, owner_id=user.id)
    db.add(team)
    db.commit()
    db.refresh(team)

    membership = TeamMember(team_id=team.id, user_id=user.id, role="admin", accepted_at=datetime.now(timezone.utc))
    db.add(membership)
    _audit_log(db, team.id, user.id, "team.created", "team", team.id, {"name": name})
    db.commit()

    return RedirectResponse(url=f"/team/{team.id}", status_code=303)


@app.get("/teams", response_class=HTMLResponse)
async def teams_list(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    memberships = db.query(TeamMember).filter(
        TeamMember.user_id == user.id,
        TeamMember.accepted_at != None,
    ).all()
    team_ids = [m.team_id for m in memberships]
    teams = db.query(Team).filter(Team.id.in_(team_ids)).all() if team_ids else []
    role_map = {m.team_id: m.role for m in memberships}
    return templates.TemplateResponse("teams.html", {"request": request, "user": user, "teams": teams, "role_map": role_map})


@app.get("/team/{team_id}", response_class=HTMLResponse)
async def team_dashboard(
    request: Request,
    team_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    membership = _check_team_member(db, team_id, user.id)
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    members = db.query(TeamMember, User).join(User, TeamMember.user_id == User.id).filter(
        TeamMember.team_id == team_id,
        TeamMember.accepted_at != None,
    ).all()
    projects = _team_projects_query(db, team_id).all()

    # ── Stats ──
    project_ids = [p.id for p in projects]
    total_projects = len(project_ids)
    if project_ids:
        scans = db.query(Scan).filter(Scan.project_id.in_(project_ids)).all()
        total_scans = len(scans)
        total_critical = sum(s.vuln_critical or 0 for s in scans if s.status == "completed")
        total_high = sum(s.vuln_high or 0 for s in scans if s.status == "completed")
        total_medium = sum(s.vuln_medium or 0 for s in scans if s.status == "completed")
        total_low = sum(s.vuln_low or 0 for s in scans if s.status == "completed")
        total_vulns = total_critical + total_high + total_medium + total_low
    else:
        total_scans = 0
        total_vulns = 0
        total_critical = 0
        total_high = 0
        total_medium = 0
        total_low = 0

    pending_invites = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.accepted_at == None,
    ).count()

    return templates.TemplateResponse("team_dashboard.html", {
        "request": request, "user": user, "team": team, "members": members, "projects": projects,
        "membership": membership,
        "stats": {
            "total_projects": total_projects, "total_scans": total_scans,
            "total_vulns": total_vulns,
            "critical": total_critical, "high": total_high,
            "medium": total_medium, "low": total_low,
        },
        "pending_invites": pending_invites,
    })


@app.get("/team/{team_id}/settings", response_class=HTMLResponse)
async def team_settings_page(
    request: Request,
    team_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    team_members = db.query(TeamMember).filter(TeamMember.team_id == team_id).all()
    user_ids = [tm.user_id for tm in team_members]
    users = {u.id: u for u in db.query(User).filter(User.id.in_(user_ids)).all()} if user_ids else {}

    return templates.TemplateResponse("team_settings.html", {"request": request, "user": user, "team": team, "team_members": team_members, "users": users})


@app.post("/api/team/{team_id}/settings")
async def team_settings_save(
    team_id: int,
    name: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    old_name = team.name
    team.name = name
    _audit_log(db, team_id, user.id, "team.settings", "team", team_id, {"name_old": old_name, "name_new": name})
    db.commit()
    return RedirectResponse(url=f"/team/{team_id}/settings", status_code=303)


@app.post("/api/team/{team_id}/invite")
async def team_invite(
    team_id: int,
    email: str = Form(...),
    role: str = Form("member"),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    invitee = db.query(User).filter(User.email == email).first()
    if not invitee:
        raise HTTPException(status_code=404, detail="User not found")

    existing = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == invitee.id,
    ).first()
    if existing:
        if existing.accepted_at:
            raise HTTPException(status_code=400, detail="User is already a team member")
        raise HTTPException(status_code=400, detail="User already invited")

    member_count = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.accepted_at != None,
    ).count()
    if member_count >= team.max_members:
        raise HTTPException(status_code=400, detail=f"Team member limit ({team.max_members}) reached")

    token = secrets.token_urlsafe(32)
    membership = TeamMember(
        team_id=team_id, user_id=invitee.id, role=role,
        invited_by=user.id, token=token,
    )
    db.add(membership)
    _audit_log(db, team_id, user.id, "member.invited", "user", invitee.id, {"email": email, "role": role})
    db.commit()

    return RedirectResponse(url=f"/team/{team_id}/settings", status_code=303)


@app.get("/team/invite/{token}", response_class=HTMLResponse)
async def accept_invite(
    request: Request,
    token: str,
    db: Session = Depends(get_db),
):
    membership = db.query(TeamMember).filter(
        TeamMember.token == token,
        TeamMember.accepted_at == None,
    ).first()
    if not membership:
        return templates.TemplateResponse("team_invite_invalid.html", {"request": request, "user": None})

    team = db.query(Team).filter(Team.id == membership.team_id).first()
    user = db.query(User).filter(User.id == membership.user_id).first()
    inviter = db.query(User).filter(User.id == membership.invited_by).first()

    return templates.TemplateResponse("team_accept_invite.html", {
        "request": request, "user": None, "team": team, "invitee_email": user.email if user else "",
        "inviter_name": inviter.full_name if inviter else "Someone", "token": token,
    })


@app.post("/api/team/invite/{token}/accept")
async def accept_invite_post(
    token: str,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    membership = db.query(TeamMember).filter(
        TeamMember.token == token,
        TeamMember.accepted_at == None,
    ).first()
    if not membership:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if membership.user_id != user.id:
        raise HTTPException(status_code=403, detail="This invitation is for a different user")

    membership.accepted_at = datetime.now(timezone.utc)
    membership.token = None
    _audit_log(db, membership.team_id, user.id, "member.accepted", "user", user.id)
    db.commit()

    return RedirectResponse(url=f"/team/{membership.team_id}", status_code=303)


@app.post("/api/team/{team_id}/members/{member_id}/remove")
async def remove_member(
    team_id: int,
    member_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    if team.owner_id == member_id:
        raise HTTPException(status_code=400, detail="Cannot remove the team owner")

    membership = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == member_id,
    ).first()
    if not membership:
        raise HTTPException(status_code=404, detail="Member not found")

    db.delete(membership)
    _audit_log(db, team_id, user.id, "member.removed", "user", member_id)
    db.commit()

    return RedirectResponse(url=f"/team/{team_id}", status_code=303)


@app.post("/api/team/{team_id}/members/{member_id}/role")
async def change_member_role(
    team_id: int,
    member_id: int,
    new_role: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if team.owner_id == member_id:
        raise HTTPException(status_code=400, detail="Cannot change the team owner's role")

    if new_role not in ("admin", "member", "viewer"):
        raise HTTPException(status_code=400, detail="Invalid role")

    membership = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == member_id,
    ).first()
    if not membership:
        raise HTTPException(status_code=404, detail="Member not found")

    old_role = membership.role
    membership.role = new_role
    _audit_log(db, team_id, user.id, "member.role_changed", "user", member_id, {"old_role": old_role, "new_role": new_role})
    db.commit()

    return RedirectResponse(url=f"/team/{team_id}", status_code=303)


@app.post("/api/team/{team_id}/leave")
async def leave_team(
    team_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if team.owner_id == user.id:
        raise HTTPException(status_code=400, detail="Team owner cannot leave. Transfer ownership or delete the team.")

    membership = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == user.id,
    ).first()
    if not membership:
        raise HTTPException(status_code=404, detail="Not a team member")

    db.delete(membership)
    _audit_log(db, team_id, user.id, "member.left", "user", user.id)
    db.commit()

    return RedirectResponse(url="/teams", status_code=303)


@app.get("/team/{team_id}/audit", response_class=HTMLResponse)
async def team_audit_log(
    request: Request,
    team_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id)
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")

    logs = db.query(AuditLog).filter(
        AuditLog.team_id == team_id,
    ).order_by(AuditLog.created_at.desc()).limit(100).all()

    user_ids = set(log.user_id for log in logs)
    users = {u.id: u for u in db.query(User).filter(User.id.in_(user_ids)).all()} if user_ids else {}

    return templates.TemplateResponse("team_audit.html", {
        "request": request, "user": user, "team": team, "logs": logs, "users": users,
    })


@app.post("/api/team/{team_id}/delete")
async def delete_team(
    team_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if team.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Only the team owner can delete the team")

    db.query(AuditLog).filter(AuditLog.team_id == team_id).delete()
    db.query(TeamMember).filter(TeamMember.team_id == team_id).delete()
    db.query(Project).filter(Project.team_id == team_id).update({"team_id": None})
    db.delete(team)
    db.commit()

    return RedirectResponse(url="/teams", status_code=303)


# ==================== ENTERPRISE ROUTES ====================

# ── Compliance Reports ──

COMPLIANCE_FRAMEWORKS = {
    "soc2": "SOC 2",
    "hipaa": "HIPAA",
    "pci-dss": "PCI DSS",
    "gdpr": "GDPR",
}


@app.get("/enterprise/compliance", response_class=HTMLResponse)
async def compliance_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    memberships = db.query(TeamMember).filter(TeamMember.user_id == user.id, TeamMember.accepted_at != None).all()
    team_ids = [m.team_id for m in memberships]
    if not team_ids:
        return templates.TemplateResponse("enterprise_compliance.html", {"request": request, "user": user, "error": "No teams found. Create or join a team first."})
    teams = {t.id: t for t in db.query(Team).filter(Team.id.in_(team_ids)).all()}
    return templates.TemplateResponse("enterprise_compliance.html", {"request": request, "user": user, "teams": teams, "frameworks": COMPLIANCE_FRAMEWORKS})


@app.get("/enterprise/compliance/report/{team_id}", response_class=HTMLResponse)
async def compliance_report(
    request: Request,
    team_id: int,
    framework: str = "soc2",
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id)
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404)

    if framework not in COMPLIANCE_FRAMEWORKS:
        raise HTTPException(status_code=400, detail=f"Unknown framework. Choose: {', '.join(COMPLIANCE_FRAMEWORKS)}")

    projects = _team_projects_query(db, team_id).all()
    project_ids = [p.id for p in projects]

    scans = db.query(Scan).filter(Scan.project_id.in_(project_ids), Scan.status == "completed").order_by(Scan.created_at.desc()).all() if project_ids else []
    vulns = db.query(Vulnerability).filter(Vulnerability.project_id.in_(project_ids)).all() if project_ids else []

    total_critical = sum(s.vuln_critical or 0 for s in scans)
    total_high = sum(s.vuln_high or 0 for s in scans)
    total_medium = sum(s.vuln_medium or 0 for s in scans)
    total_low = sum(s.vuln_low or 0 for s in scans)

    top_vulns = db.query(Vulnerability).filter(Vulnerability.project_id.in_(project_ids)).order_by(Vulnerability.severity.desc()).limit(20).all() if project_ids else []

    members = db.query(TeamMember, User).join(User, TeamMember.user_id == User.id).filter(
        TeamMember.team_id == team_id, TeamMember.accepted_at != None,
    ).all()

    report_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    framework_name = COMPLIANCE_FRAMEWORKS[framework]

    return templates.TemplateResponse("enterprise_report.html", {
        "request": request, "user": user, "team": team, "framework": framework_name,
        "report_date": report_date, "projects": projects, "scans": scans,
        "total_critical": total_critical, "total_high": total_high,
        "total_medium": total_medium, "total_low": total_low,
        "total_vulns": total_critical + total_high + total_medium + total_low,
        "top_vulns": top_vulns, "members": members,
    })


# ── Custom Roles ──

@app.get("/enterprise/roles", response_class=HTMLResponse)
async def custom_roles_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    memberships = db.query(TeamMember).filter(TeamMember.user_id == user.id, TeamMember.accepted_at != None).all()
    team_ids = [m.team_id for m in memberships]
    admin_of = [m.team_id for m in memberships if m.role == "admin"]
    teams = {t.id: t for t in db.query(Team).filter(Team.id.in_(team_ids)).all()} if team_ids else {}
    roles = db.query(CustomRole).filter(CustomRole.team_id.in_(team_ids)).all() if team_ids else []
    return templates.TemplateResponse("enterprise_roles.html", {"request": request, "user": user, "teams": teams, "roles": roles, "admin_of": admin_of})


@app.post("/api/enterprise/roles")
async def create_custom_role(
    team_id: int = Form(...),
    name: str = Form(...),
    permissions: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404)

    perms = [p.strip() for p in permissions.split(",") if p.strip()]
    valid_perms = {"view", "scan", "schedule", "manage_members", "manage_projects", "manage_policies", "manage_alerts", "export"}
    for p in perms:
        if p not in valid_perms:
            raise HTTPException(status_code=400, detail=f"Invalid permission: {p}. Valid: {', '.join(sorted(valid_perms))}")

    role = CustomRole(team_id=team_id, name=name, permissions=perms)
    db.add(role)
    _audit_log(db, team_id, user.id, "role.created", "custom_role", resource_id=role.id, details={"name": name, "permissions": perms})
    db.commit()
    return RedirectResponse(url="/enterprise/roles", status_code=303)


@app.post("/api/enterprise/roles/{role_id}/delete")
async def delete_custom_role(
    role_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    role = db.query(CustomRole).filter(CustomRole.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404)
    _check_team_member(db, role.team_id, user.id, roles=["admin"])
    db.delete(role)
    _audit_log(db, role.team_id, user.id, "role.deleted", "custom_role", resource_id=role_id)
    db.commit()
    return RedirectResponse(url="/enterprise/roles", status_code=303)


# ── API Keys ──

@app.get("/enterprise/api-keys", response_class=HTMLResponse)
async def api_keys_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    memberships = db.query(TeamMember).filter(TeamMember.user_id == user.id, TeamMember.accepted_at != None).all()
    team_ids = [m.team_id for m in memberships]
    teams = {t.id: t for t in db.query(Team).filter(Team.id.in_(team_ids)).all()} if team_ids else {}
    keys = db.query(ApiKey).filter(ApiKey.user_id == user.id, ApiKey.revoked == 0).all()
    return templates.TemplateResponse("enterprise_api_keys.html", {"request": request, "user": user, "teams": teams, "keys": keys})


@app.post("/api/enterprise/api-keys")
async def create_api_key(
    request: Request,
    name: str = Form(...),
    team_id: int = Form(0),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    _: None = Depends(apikey_limiter),
):
    import hashlib, secrets as sec
    raw_key = f"vl_{sec.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    key_prefix = raw_key[:10]

    actual_team_id = team_id if team_id > 0 else None

    api_key = ApiKey(
        user_id=user.id,
        team_id=actual_team_id,
        name=name,
        key_prefix=key_prefix,
        key_hash=key_hash,
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)

    return templates.TemplateResponse("enterprise_api_key_created.html", {
        "request": request, "user": user, "api_key": raw_key, "name": name,
    })


@app.post("/api/enterprise/api-keys/{key_id}/revoke")
async def revoke_api_key(
    key_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    key = db.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.user_id == user.id).first()
    if not key:
        raise HTTPException(status_code=404)
    key.revoked = 1
    db.commit()
    return RedirectResponse(url="/enterprise/api-keys", status_code=303)


# ── Data Retention ──

@app.get("/enterprise/retention", response_class=HTMLResponse)
async def retention_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    memberships = db.query(TeamMember).filter(TeamMember.user_id == user.id, TeamMember.accepted_at != None).all()
    admin_of = [m.team_id for m in memberships if m.role == "admin"]
    teams = {t.id: t for t in db.query(Team).filter(Team.id.in_(admin_of)).all()} if admin_of else {}
    configs = {r.team_id: r for r in db.query(DataRetention).filter(DataRetention.team_id.in_(admin_of)).all()} if admin_of else {}
    return templates.TemplateResponse("enterprise_retention.html", {"request": request, "user": user, "teams": teams, "configs": configs})


@app.post("/api/enterprise/retention")
async def set_retention(
    team_id: int = Form(...),
    scan_retention_days: int = Form(90),
    vuln_retention_days: int = Form(180),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    _check_team_member(db, team_id, user.id, roles=["admin"])
    team = db.query(Team).filter(Team.id == team_id).first()
    if not team:
        raise HTTPException(status_code=404)

    config = db.query(DataRetention).filter(DataRetention.team_id == team_id).first()
    if config:
        config.scan_retention_days = scan_retention_days
        config.vuln_retention_days = vuln_retention_days
    else:
        config = DataRetention(team_id=team_id, scan_retention_days=scan_retention_days, vuln_retention_days=vuln_retention_days)
        db.add(config)
    _audit_log(db, team_id, user.id, "retention.updated", "data_retention", details={"scan_days": scan_retention_days, "vuln_days": vuln_retention_days})
    db.commit()
    return RedirectResponse(url="/enterprise/retention", status_code=303)


# ── Scheduler: data retention cleanup ──

def _retention_cleanup():
    """Delete old scans and vulns based on retention configs. Runs in scheduler."""
    db = SessionLocal()
    try:
        configs = db.query(DataRetention).all()
        now = datetime.now(timezone.utc)
        for cfg in configs:
            team_projects = db.query(Project.id).filter(Project.team_id == cfg.team_id).all()
            project_ids = [p.id for p in team_projects]
            if not project_ids:
                continue
            if cfg.scan_retention_days:
                cutoff = now - timedelta(days=cfg.scan_retention_days)
                old_scans = db.query(Scan).filter(Scan.project_id.in_(project_ids), Scan.created_at < cutoff).all()
                for s in old_scans:
                    db.query(Vulnerability).filter(Vulnerability.scan_id == s.id).delete()
                    db.delete(s)
            if cfg.vuln_retention_days:
                cutoff = now - timedelta(days=cfg.vuln_retention_days)
                db.query(Vulnerability).filter(
                    Vulnerability.project_id.in_(project_ids),
                    Vulnerability.created_at < cutoff,
                ).delete(synchronize_session=False)
        db.commit()
    except Exception as e:
        print(f"[retention] error: {e}")
    finally:
        db.close()


# ==================== MARKETING ROUTES ====================

feature_pages = {
    "continuous-monitoring": "feature_continuous_monitoring.html",
    "dashboard-analytics": "feature_dashboard_analytics.html",
    "alerts-notifications": "feature_alerts_notifications.html",
    "team-collaboration": "feature_team_collaboration.html",
    "vex-management": "feature_vex_management.html",
    "policy-engine": "feature_policy_engine.html",
    "ci-cd-integration": "feature_ci_cd_integration.html",
    "api-integrations": "feature_api_integrations.html",
    "enterprise-security": "feature_enterprise_security.html",
    "compliance-reports": "feature_compliance_reports.html",
}


@app.get("/features", response_class=HTMLResponse)
async def features_page(request: Request, user: User = Depends(get_current_user)):
    ctx = get_pricing_context()
    return templates.TemplateResponse("features.html", {"request": request, "user": user, **ctx})


@app.get("/features/{slug}", response_class=HTMLResponse)
async def feature_detail(request: Request, slug: str, user: User = Depends(get_current_user)):
    template = feature_pages.get(slug)
    if not template:
        raise HTTPException(status_code=404, detail="Feature not found")
    ctx = get_pricing_context()
    return templates.TemplateResponse(template, {"request": request, "user": user, **ctx})


@app.get("/compare", response_class=HTMLResponse)
async def compare_page(request: Request, user: User = Depends(get_current_user)):
    ctx = get_pricing_context()
    return templates.TemplateResponse("compare.html", {"request": request, "user": user, **ctx})


@app.get("/faq", response_class=HTMLResponse)
async def faq_page(request: Request, user: User = Depends(get_current_user)):
    ctx = get_pricing_context()
    return templates.TemplateResponse("faq.html", {"request": request, "user": user, **ctx})


# ==================== STRIPE ROUTES ====================

@app.get("/pricing", response_class=HTMLResponse)
async def pricing_page(request: Request, user: User = Depends(get_current_user)):
    ctx = get_pricing_context()
    return templates.TemplateResponse("pricing.html", {"request": request, "user": user, **ctx})


@app.get("/api/create-checkout/{tier}")
async def create_checkout(
    tier: str,
    billing: str = "monthly",
    user: User = Depends(require_user),
):
    price_map = {
        "pro": (payments.PRICE_PRO, payments.PRICE_PRO_ANNUAL),
        "team": (payments.PRICE_TEAM, payments.PRICE_TEAM_ANNUAL),
        "enterprise": (payments.PRICE_ENTERPRISE, payments.PRICE_ENTERPRISE_ANNUAL),
    }
    if tier not in price_map:
        raise HTTPException(status_code=400, detail="Invalid tier")

    monthly_id, annual_id = price_map[tier]
    price_id = annual_id if billing == "annual" else monthly_id
    if not price_id:
        raise HTTPException(status_code=500, detail="Stripe not configured")

    checkout_url = payments.create_checkout_session(user, price_id, tier, billing)
    if not checkout_url:
        raise HTTPException(status_code=500, detail="Failed to create checkout session")

    return RedirectResponse(url=checkout_url)


@app.get("/payment/success", response_class=HTMLResponse)
async def payment_success(
    request: Request,
    session_id: str = "",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    upgraded = False
    if user and session_id:
        try:
            checkout_session = stripe.checkout.Session.retrieve(session_id)
            session_user_id = checkout_session.get("metadata", {}).get("user_id")
            if str(user.id) != session_user_id:
                return templates.TemplateResponse(
                    "payment_success.html",
                    {"request": request, "user": user, "session_id": session_id, "upgraded": False, "error": "Session does not match your account"},
                )
            if checkout_session.get("payment_status") == "paid":
                tier = checkout_session.get("metadata", {}).get("tier", "pro")
                user.tier = tier
                db.commit()
                upgraded = True
        except Exception:
            pass
    return templates.TemplateResponse(
        "payment_success.html",
        {"request": request, "user": user, "session_id": session_id, "upgraded": upgraded},
    )


@app.post("/api/stripe-webhook")
async def stripe_webhook(request: Request, db: Session = Depends(get_db), _: None = Depends(webhook_limiter)):
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")

    event = payments.handle_webhook(payload, sig_header)
    if not event:
        raise HTTPException(status_code=400, detail="Invalid webhook")

    if event.get("type") == "checkout.session.completed":
        session = event["data"]["object"]
        user_id = int(session.get("metadata", {}).get("user_id", 0))
        tier = session.get("metadata", {}).get("tier", "pro")

        user = db.query(User).filter(User.id == user_id).first()
        if user:
            billing = session.get("metadata", {}).get("billing", "monthly")
            user.tier = tier
            user.stripe_customer_id = session.get("customer")
            db.commit()
            analytics.track_upgrade(str(user_id), tier, billing)

    elif event.get("type") == "customer.subscription.updated":
        subscription = event["data"]["object"]
        if subscription.get("status") == "canceled":
            customer_id = subscription.get("customer")
            user = db.query(User).filter(User.stripe_customer_id == customer_id).first()
            if user:
                user.tier = "free"
                db.commit()

    return {"status": "ok"}


# ==================== PAGE ROUTES ====================

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user:
        ctx = get_pricing_context()
        return templates.TemplateResponse("landing.html", {"request": request, "user": None, **ctx})

    if user and not user.onboarding_done:
        return RedirectResponse(url="/onboarding")

    projects = db.query(Project).filter(Project.user_id == user.id).order_by(Project.updated_at.desc()).all()

    # Also include team projects
    memberships = db.query(TeamMember).filter(
        TeamMember.user_id == user.id,
        TeamMember.accepted_at != None,
    ).all()
    team_ids = [m.team_id for m in memberships]
    team_projects = []
    if team_ids:
        team_projects = db.query(Project).filter(
            Project.team_id.in_(team_ids),
            Project.user_id != user.id,
        ).order_by(Project.updated_at.desc()).all()
    all_projects = projects + team_projects

    # ── Stats ──
    all_proj_ids = [p.id for p in all_projects]
    all_scans = []
    if all_proj_ids:
        all_scans = db.query(Scan).filter(Scan.project_id.in_(all_proj_ids)).all()
    total_scans = len(all_scans)
    total_critical = sum(s.vuln_critical or 0 for s in all_scans if s.status == "completed")
    total_high = sum(s.vuln_high or 0 for s in all_scans if s.status == "completed")
    total_medium = sum(s.vuln_medium or 0 for s in all_scans if s.status == "completed")
    total_low = sum(s.vuln_low or 0 for s in all_scans if s.status == "completed")
    total_vulns = total_critical + total_high + total_medium + total_low

    # ── Project data with latest scan ──
    project_data = []
    for proj in all_projects:
        latest_scan = db.query(Scan).filter(
            Scan.project_id == proj.id
        ).order_by(Scan.created_at.desc()).first()
        project_data.append({"project": proj, "latest_scan": latest_scan})

    # ── Trend data: vuln totals per scan date (last 14) ──
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    recent_scans = []
    for s in all_scans:
        if s.status != "completed" or not s.created_at:
            continue
        st = s.created_at
        if st.tzinfo is None:
            st = st.replace(tzinfo=timezone.utc)
        if st >= cutoff:
            recent_scans.append(s)
    date_groups = {}
    for s in recent_scans:
        d = s.created_at.date()
        if d not in date_groups:
            date_groups[d] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        date_groups[d]["critical"] += s.vuln_critical or 0
        date_groups[d]["high"] += s.vuln_high or 0
        date_groups[d]["medium"] += s.vuln_medium or 0
        date_groups[d]["low"] += s.vuln_low or 0
    trend = [{"date": str(d), **v} for d, v in sorted(date_groups.items())][-14:]
    max_trend = max((t["critical"] + t["high"] + t["medium"] + t["low"]) for t in trend) if trend else 0

    return templates.TemplateResponse(
        "dashboard.html", {
            "request": request, "project_data": project_data, "user": user,
            "stats": {
                "total_projects": len(all_projects),
                "total_scans": total_scans,
                "total_vulns": total_vulns,
                "critical": total_critical,
                "high": total_high,
                "medium": total_medium,
                "low": total_low,
            },
            "trend": trend, "max_trend": max_trend, "teams": memberships,
            "team_names": {t.id: t.name for t in db.query(Team).filter(Team.id.in_(team_ids)).all()} if team_ids else {},
        }
    )


@app.get("/projects/{project_id}", response_class=HTMLResponse)
async def project_detail(
    request: Request, project_id: int,
    severity: str = None,
    search: str = "",
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)

    scans = db.query(Scan).filter(
        Scan.project_id == project_id
    ).order_by(Scan.created_at.desc()).all()

    latest_scan = scans[0] if scans else None
    vulns = []
    if latest_scan:
        vulns = db.query(Vulnerability).filter(
            Vulnerability.scan_id == latest_scan.id
        ).all()

    if severity:
        vulns = [v for v in vulns if v.severity.lower() == severity.lower()]
    if search:
        search_lower = search.lower()
        vulns = [v for v in vulns if search_lower in v.cve_id.lower() or search_lower in v.package_name.lower()]

    schedule = db.query(ScanSchedule).filter(
        ScanSchedule.project_id == project_id,
        ScanSchedule.user_id == user.id,
    ).first()

    return templates.TemplateResponse(
        "project.html",
        {"request": request, "project": project, "scans": scans, "vulns": vulns, "latest_scan": latest_scan, "user": user, "schedule": schedule},
    )


# ==================== API ROUTES ====================

@app.get("/health")
async def health():
    return {"status": "ok", "version": "0.2.0"}


bg_image_path = os.path.expanduser("~/Downloads/_.jpeg")
if not os.path.exists(bg_image_path):
    # fallback: look in project
    fallback = Path(__file__).parent.parent / "cli" / "vulnledger_bust.jpeg"
    if fallback.exists():
        bg_image_path = str(fallback)


@app.get("/api/background-image")
async def background_image():
    if os.path.exists(bg_image_path):
        return FileResponse(bg_image_path, media_type="image/jpeg")
    return PlainTextResponse("", status_code=404)


@app.post("/api/onboarding/project")
async def onboarding_create_project(
    name: str = Form(...),
    repo_url: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = Project(name=name, repo_url=repo_url, user_id=user.id)
    db.add(project)
    db.commit()
    db.refresh(project)
    return {"project_id": project.id, "name": project.name}


@app.post("/api/projects")
async def create_project(
    request: Request,
    name: str = Form(...),
    repo_url: str = Form(""),
    description: str = Form(""),
    local_path: str = Form(""),
    team_id: int = Form(0),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    if user.tier == "free":
        project_count = db.query(Project).filter(Project.user_id == user.id).count()
        if project_count >= 3:
            projects = db.query(Project).filter(Project.user_id == user.id).all()
            project_data = []
            for proj in projects:
                latest_scan = db.query(Scan).filter(Scan.project_id == proj.id).order_by(Scan.created_at.desc()).first()
                project_data.append({"project": proj, "latest_scan": latest_scan})
            return templates.TemplateResponse(
                "dashboard.html",
                {"request": request, "project_data": project_data, "user": user, "error": "Free tier limited to 3 projects. Upgrade to Pro for unlimited."},
            )

    actual_team_id = team_id if team_id > 0 else None
    if actual_team_id:
        _check_team_member(db, actual_team_id, user.id, roles=["admin", "member"])

    validated = validate_project_path(local_path, user.id) if local_path else None
    project = Project(
        name=name,
        repo_url=repo_url or None,
        description=description or None,
        local_path=validated,
        user_id=user.id,
        team_id=actual_team_id,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    if actual_team_id:
        _audit_log(db, actual_team_id, user.id, "project.created", "project", project.id, {"name": name})

    return RedirectResponse(url=f"/projects/{project.id}", status_code=303)


import tempfile
import shutil


async def _resolve_scan_target(project, user_id) -> str:
    """Return a local path to scan. Clones git repos if needed."""
    if project.repo_url:
        tmp = tempfile.mkdtemp(prefix="vulnledger_")
        path = Path(tmp) / "repo"
        try:
            proc = await asyncio.create_subprocess_exec(
                "git", "clone", "--depth=1", project.repo_url, str(path),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=120)
            if proc.returncode != 0:
                raise Exception(f"git clone failed (exit {proc.returncode})")
            return str(path)
        except Exception:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
    return validate_project_path(project.local_path, user_id, require_exists=True)


async def _run_scan_background(scan_id: int, project_id: int, user: User, db_factory, scan_path: str = None, cleanup_path: str = None):
    """Run scan in background, update DB when done.

    If scan_path is provided, use it directly (uploaded zip).
    Otherwise resolve via git clone or local_path.
    cleanup_path is removed after scan (temp dir from zip or git clone).
    """
    db = db_factory()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        project = db.query(Project).filter(Project.id == project_id).first()
        if not scan or not project:
            db.close()
            return

        if scan_path is None:
            scan_path = await _resolve_scan_target(project, user.id)
        if cleanup_path is None and project.repo_url:
            cleanup_path = str(Path(scan_path).parent.parent) if scan_path else None
        result = await asyncio.to_thread(scan_project, scan_path)
        if result.get("error"):
            scan.status = "failed"
            scan.error_message = result["error"]
        else:
            scan.status = "completed"
            scan.component_count = result.get("component_count", 0)
            scan.vuln_critical = result["summary"].get("critical", 0)
            scan.vuln_high = result["summary"].get("high", 0)
            scan.vuln_medium = result["summary"].get("medium", 0)
            scan.vuln_low = result["summary"].get("low", 0)
            scan.vuln_unknown = result["summary"].get("unknown", 0)
            scan.total_vulnerabilities = sum(result["summary"].values())
            scan.sbom_json = result.get("sbom")
            scan.vuln_json = result

            for cve in result.get("cve_details", []):
                vuln = Vulnerability(
                    scan_id=scan.id,
                    project_id=project_id,
                    user_id=user.id,
                    cve_id=cve["cve_id"],
                    severity=cve["severity"].lower(),
                    package_name=cve["package_name"],
                    installed_version=cve["installed_version"],
                    fixed_version=cve["fixed_version"],
                    description=cve["description"],
                    url=cve["url"],
                )
                db.add(vuln)

            project.updated_at = datetime.now(timezone.utc)
        db.commit()

        if scan.status == "completed" and user.email:
            alert_config = db.query(AlertConfig).filter(AlertConfig.user_id == user.id).first()
            if alert_config and alert_config.enabled:
                severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                min_level = severity_order.get(alert_config.min_severity, 4)
                found_level = 0
                max_sev = "low"
                for sev, level in severity_order.items():
                    count = getattr(scan, f"vuln_{sev}", 0) or 0
                    if count > 0 and level >= min_level:
                        if level > found_level:
                            found_level = level
                            max_sev = sev

                if found_level >= min_level:
                    from .payments import BASE_URL
                    total_found = sum(
                        getattr(scan, f"vuln_{sev}", 0) or 0
                        for sev in ["critical", "high", "medium", "low"]
                        if severity_order.get(sev, 0) >= min_level
                    )
                    if alert_config.digest == "instant":
                        if user.email:
                            send_critical_vuln_alert(
                                email=user.email, project_name=project.name,
                                vuln_count=total_found,
                                project_url=f"{BASE_URL}/projects/{project.id}",
                            )
                        if alert_config.slack_webhook_url:
                            from .slack import send_slack_alert
                            send_slack_alert(
                                webhook_url=alert_config.slack_webhook_url,
                                project_name=project.name, vuln_count=total_found,
                                project_url=f"{BASE_URL}/projects/{project.id}",
                                severity=max_sev,
                            )
                    else:
                        digest = AlertDigest(
                            user_id=user.id, project_id=project.id,
                            scan_id=scan.id, severity=max_sev,
                            cve_count=scan.total_vulnerabilities or 0,
                        )
                        db.add(digest)
                        db.commit()

        if scan.status == "completed":
            policies = db.query(Policy).filter(
                Policy.user_id == user.id, Policy.enabled == 1,
            ).all()
            for p in policies:
                sev = p.conditions.get("severity", "critical")
                min_count = p.conditions.get("min_count", 1)
                actual = getattr(scan, f"vuln_{sev}", 0) or 0
                if actual >= min_count and p.action == "alert":
                    if user.email:
                        from .payments import BASE_URL
                        send_critical_vuln_alert(
                            email=user.email,
                            project_name=f"{project.name} (policy: {p.name})",
                            vuln_count=actual,
                            project_url=f"{BASE_URL}/projects/{project.id}",
                        )
        analytics.track_scan(str(user.id), project_id, scan.status, scan.total_vulnerabilities or 0)
    except Exception as e:
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.status = "failed"
                scan.error_message = str(e)[:500]
                db.commit()
            analytics.track_scan(str(user.id), project_id, "failed", 0)
        except Exception:
            pass
    finally:
        db.close()
        if cleanup_path:
            import shutil
            shutil.rmtree(cleanup_path, ignore_errors=True)


@app.get("/api/projects/{project_id}/scan")
async def trigger_scan(
    project_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    _: None = Depends(scan_limiter),
):
    project = _resolve_project(db, project_id, user.id)
    if project.team_id:
        _check_team_member(db, project.team_id, user.id, roles=["admin", "member"])

    has_repo = bool(project.repo_url)
    if not has_repo and not project.local_path:
        return JSONResponse({"error": "Set a git repo URL or local path first"}, status_code=400)

    if user.tier == "free":
        recent_scans = db.query(Scan).filter(
            Scan.user_id == user.id,
            Scan.created_at >= datetime.now(timezone.utc) - timedelta(hours=24),
        ).count()
        if recent_scans >= 5:
            return JSONResponse({"error": "Free tier limited to 5 scans/day"}, status_code=429)

    scan = Scan(project_id=project_id, user_id=user.id, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    asyncio.create_task(_run_scan_background(scan.id, project_id, user, SessionLocal))

    return JSONResponse({"scan_id": scan.id, "status": "running"})


@app.get("/api/projects/{project_id}/scan/{scan_id}")
async def get_scan_status(
    project_id: int, scan_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.project_id == project_id, Scan.user_id == user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "error": scan.error_message,
        "component_count": scan.component_count,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "summary": {
            "critical": scan.vuln_critical or 0,
            "high": scan.vuln_high or 0,
            "medium": scan.vuln_medium or 0,
            "low": scan.vuln_low or 0,
        },
    }


@app.post("/api/projects/{project_id}/set-path")
async def set_local_path(
    project_id: int,
    local_path: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)
    if project.team_id:
        _check_team_member(db, project.team_id, user.id, roles=["admin", "member"])
    project.local_path = validate_project_path(local_path, user.id)
    db.commit()
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@app.post("/api/projects/{project_id}/set-repo")
async def set_repo_url(
    project_id: int,
    repo_url: str = Form(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)
    if project.team_id:
        _check_team_member(db, project.team_id, user.id, roles=["admin", "member"])
    project.repo_url = repo_url
    db.commit()
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


UPLOAD_MAX_SIZE = 50 * 1024 * 1024  # 50 MB


@app.post("/api/projects/{project_id}/upload-scan")
async def upload_and_scan(
    project_id: int,
    file: UploadFile = File(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    _: None = Depends(scan_limiter),
):
    project = _resolve_project(db, project_id, user.id)
    if not file.filename or not file.filename.endswith(".zip"):
        return JSONResponse({"error": "Only .zip files accepted"}, status_code=400)

    content = await file.read()
    if len(content) > UPLOAD_MAX_SIZE:
        return JSONResponse({"error": "File too large (max 50 MB)"}, status_code=400)

    import zipfile, tempfile, shutil, uuid

    scan_dir = Path(tempfile.gettempdir()) / "vulnledger_uploads" / str(uuid.uuid4())
    scan_dir.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            zf.extractall(str(scan_dir))
    except zipfile.BadZipFile:
        shutil.rmtree(str(scan_dir), ignore_errors=True)
        return JSONResponse({"error": "Invalid zip file"}, status_code=400)

    scan = Scan(project_id=project_id, user_id=user.id, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    asyncio.create_task(_run_scan_background(scan.id, project_id, user, SessionLocal, scan_path=str(scan_dir), cleanup_path=str(scan_dir)))

    return JSONResponse({"scan_id": scan.id, "status": "running"})


@app.post("/api/projects/{project_id}/delete")
async def delete_project(
    project_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)
    if project.user_id != user.id:
        if not project.team_id:
            raise HTTPException(status_code=403, detail="Only the project owner can delete this project")
        _check_team_member(db, project.team_id, user.id, roles=["admin"])

    db.query(Vulnerability).filter(Vulnerability.project_id == project_id).delete()
    db.query(Scan).filter(Scan.project_id == project_id).delete()
    db.query(ScanSchedule).filter(ScanSchedule.project_id == project_id).delete()
    db.query(AlertDigest).filter(AlertDigest.project_id == project_id).delete()
    db.query(Policy).filter(Policy.project_id == project_id).delete()
    db.delete(project)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


@app.get("/api/projects/{project_id}/sbom")
async def download_sbom(
    project_id: int,
    scan_id: int = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)

    if user.tier == "free":
        raise HTTPException(status_code=403, detail="SBOM download requires Pro tier. Upgrade at /pricing")

    if scan_id:
        scan = db.query(Scan).filter(Scan.id == scan_id, Scan.project_id == project_id).first()
    else:
        scan = db.query(Scan).filter(
            Scan.project_id == project_id, Scan.status == "completed"
        ).order_by(Scan.created_at.desc()).first()

    if not scan or not scan.sbom_json:
        raise HTTPException(status_code=404, detail="No SBOM found")

    return JSONResponse(
        content=scan.sbom_json,
        headers={"Content-Disposition": f"attachment; filename=sbom-{project.name}-{scan.id}.json"},
    )


@app.get("/api/projects/{project_id}/vulns")
async def get_vulnerabilities(
    request: Request,
    project_id: int,
    severity: str = None,
    search: str = "",
    scan_id: int = None,
    page: int = 1,
    per_page: int = 50,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)

    query = db.query(Vulnerability).filter(Vulnerability.project_id == project_id)

    if scan_id:
        query = query.filter(Vulnerability.scan_id == scan_id)
    else:
        latest = db.query(Scan).filter(
            Scan.project_id == project_id,
            Scan.status == "completed",
        ).order_by(Scan.created_at.desc()).first()
        if latest:
            query = query.filter(Vulnerability.scan_id == latest.id)
        else:
            return templates.TemplateResponse("vuln_table.html", {"request": request, "vulns": [], "project": project, "page": 1, "total": 0, "per_page": per_page})

    if severity:
        query = query.filter(Vulnerability.severity.ilike(severity))

    if search:
        search_term = f"%{search}%"
        query = query.filter(
            Vulnerability.cve_id.ilike(search_term) |
            Vulnerability.package_name.ilike(search_term)
        )

    total = query.count()
    offset = (page - 1) * per_page
    vulns = query.order_by(Vulnerability.severity.desc()).offset(offset).limit(per_page).all()

    return templates.TemplateResponse(
        "vuln_table.html",
        {"request": request, "vulns": vulns, "project": project, "page": page, "total": total, "per_page": per_page},
    )


@app.get("/api/projects/{project_id}/export")
async def export_vulnerabilities_csv(
    project_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    project = _resolve_project(db, project_id, user.id)

    latest_scan = db.query(Scan).filter(
        Scan.project_id == project_id,
        Scan.status == "completed",
    ).order_by(Scan.created_at.desc()).first()

    if not latest_scan:
        raise HTTPException(status_code=404, detail="No completed scans found")

    vulns = db.query(Vulnerability).filter(
        Vulnerability.project_id == project_id,
        Vulnerability.scan_id == latest_scan.id,
    ).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["CVE ID", "Severity", "Package", "Installed Version", "Fixed Version", "Description", "URL"])

    for v in vulns:
        writer.writerow([v.cve_id, v.severity, v.package_name, v.installed_version, v.fixed_version, v.description, v.url])

    csv_content = output.getvalue()
    output.close()

    return PlainTextResponse(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=vulns-{project.name}-{datetime.now(timezone.utc).strftime('%Y%m%d')}.csv"},
    )


# ==================== CONTINUOUS MONITORING ====================

@app.post("/api/projects/{project_id}/schedule")
async def set_schedule(
    project_id: int,
    interval: str = Form("daily"),
    enabled: int = Form(1),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    if user.tier == "free":
        raise HTTPException(status_code=403, detail="Continuous monitoring requires Pro tier")
    project = _resolve_project(db, project_id, user.id)
    if project.team_id:
        _check_team_member(db, project.team_id, user.id, roles=["admin", "member"])

    valid_intervals = {"daily", "weekly", "monthly"}
    if interval not in valid_intervals:
        raise HTTPException(status_code=400, detail=f"Invalid interval. Choose from: {', '.join(sorted(valid_intervals))}")

    schedule = db.query(ScanSchedule).filter(
        ScanSchedule.project_id == project_id,
        ScanSchedule.user_id == user.id,
    ).first()
    if schedule:
        schedule.interval = interval
        schedule.enabled = enabled
        if enabled and not schedule.next_run_at:
            schedule.next_run_at = datetime.now(timezone.utc) + timedelta(minutes=1)
    else:
        schedule = ScanSchedule(
            project_id=project_id,
            user_id=user.id,
            interval=interval,
            enabled=enabled,
            next_run_at=datetime.now(timezone.utc) + timedelta(minutes=1) if enabled else None,
        )
        db.add(schedule)
    db.commit()
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)

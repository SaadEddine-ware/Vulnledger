import os, tempfile, pytest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from fastapi import Depends
from starlette.requests import Request
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timezone

os.environ["VULNLEDGER_SECRET"] = "test-secret-key"
os.environ["VULNLEDGER_BASE_URL"] = "http://testserver"
os.environ["STRIPE_SECRET_KEY"] = ""
os.environ["STRIPE_PUBLISHABLE_KEY"] = ""
os.environ["STRIPE_PRICE_PRO"] = ""
os.environ["STRIPE_PRICE_TEAM"] = ""
os.environ["STRIPE_PRICE_ENTERPRISE"] = ""
os.environ["STRIPE_WEBHOOK_SECRET"] = ""

TEST_UPLOAD_DIR = Path("/tmp/vulnledger-test-uploads")
os.environ["VULNLEDGER_UPLOAD_DIR"] = str(TEST_UPLOAD_DIR)
TEST_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def user_upload_dir(user_id: int) -> Path:
    """Return the scoped upload directory for a test user, creating it if needed."""
    d = TEST_UPLOAD_DIR / str(user_id)
    d.mkdir(parents=True, exist_ok=True)
    return d


# Pre-create upload dirs for common test user IDs (test DBs use auto-increment starting at 1)
for _uid in range(1, 21):
    user_upload_dir(_uid)


def make_test_path(user_id: int, name: str = "test-path") -> str:
    """Create an existing path within a user's upload directory and return it."""
    p = user_upload_dir(user_id) / name
    if name.endswith("nonexistent"):
        return str(p)
    p.mkdir(parents=True, exist_ok=True)
    # Create a marker file so the directory is "not empty" for syft-like purposes
    (p / ".vulnledger-test").touch(exist_ok=True)
    return str(p)

from app.database import Base, get_db, User, Project, Scan, Vulnerability, ScanSchedule, AlertConfig, AlertDigest, Policy, Team, TeamMember, AuditLog, CustomRole, ApiKey, DataRetention, PasswordResetToken
from app.main import app


async def _override_user(request: Request, db = Depends(get_db)):
    from app.auth import get_current_user
    user = await get_current_user(request, db)
    if user is not None:
        user.onboarding_done = 1
    return user


@pytest.fixture(scope="function")
def db_engine():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    db_path = tmp.name
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    yield engine
    os.unlink(db_path)


@pytest.fixture(scope="function")
def db_session(db_engine):
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=db_engine)
    session = TestSession()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(scope="function", autouse=True)
def reset_rate_limiters():
    """Clear in-memory rate limiter state between tests."""
    from app.main import login_limiter, register_limiter, forgot_limiter, scan_limiter, webhook_limiter, apikey_limiter
    for limiter in [login_limiter, register_limiter, forgot_limiter, scan_limiter, webhook_limiter, apikey_limiter]:
        limiter.reset()


@pytest.fixture(scope="function", autouse=True)
def skip_onboarding():
    """Mark all test users as having completed onboarding."""
    from app.main import app as _app
    from app.auth import get_current_user

    original_overrides = _app.dependency_overrides.copy()
    _app.dependency_overrides[get_current_user] = _override_user
    yield
    _app.dependency_overrides.clear()
    _app.dependency_overrides.update(original_overrides)


@pytest.fixture(scope="function", autouse=True)
def mock_scanner():
    """Mock scan_project to return a quick result instead of running syft."""
    fake_result = {
        "target": "/tmp",
        "component_count": 2,
        "summary": {"critical": 1, "high": 2, "medium": 0, "low": 0, "unknown": 0},
        "cve_details": [
            {"cve_id": "CVE-2023-MOCK1", "severity": "critical",
             "package_name": "libmock", "installed_version": "1.0",
             "fixed_version": "1.1", "description": "Test vuln",
             "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-MOCK1"},
            {"cve_id": "CVE-2023-MOCK2", "severity": "high",
             "package_name": "libmock2", "installed_version": "2.0",
             "fixed_version": "unfixed", "description": "Test vuln 2",
             "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-MOCK2"},
        ],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "error": None,
    }
    with patch("app.main.scan_project", return_value=fake_result):
        yield


@pytest.fixture(scope="function")
def client(db_engine):
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=db_engine)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()

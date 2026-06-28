import pytest
from app.database import User, Scan
from .conftest import make_test_path


def _login(client, email="scan_test@example.com", password="secret123"):
    client.post("/register", data={"email": email, "password": password, "full_name": ""}, follow_redirects=False)
    client.post("/login", data={"email": email, "password": password})


class TestScans:
    def test_trigger_scan_no_path(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "no-path"}, follow_redirects=False)
        resp = client.get("/api/projects/1/scan", follow_redirects=False)
        assert resp.status_code == 400
        assert "No local path set" in resp.text or "No local path" in resp.text

    def test_trigger_scan_invalid_path(self, client):
        _login(client)
        p = make_test_path(1, "nonexistent")
        client.post("/api/projects", data={"name": "bad-path", "local_path": p}, follow_redirects=False)
        resp = client.get("/api/projects/1/scan", follow_redirects=False)
        assert resp.status_code == 400
        assert "does not exist" in resp.text

    def test_trigger_scan_valid_path(self, client):
        _login(client)
        p = make_test_path(1, "scan-valid")
        client.post("/api/projects", data={"name": "good-path", "local_path": p}, follow_redirects=False)
        resp = client.get("/api/projects/1/scan", follow_redirects=False)
        assert resp.status_code == 303

    def test_trigger_scan_nonexistent_project(self, client):
        _login(client)
        resp = client.get("/api/projects/999/scan", follow_redirects=False)
        assert resp.status_code == 404

    def test_trigger_scan_other_users_project(self, client, db_session):
        other = User(email="other_scan@example.com", hashed_password="x", tier="free")
        db_session.add(other)
        db_session.commit()
        from app.database import Project
        p2 = make_test_path(other.id, "other-path")
        proj = Project(name="other-scope", user_id=other.id, local_path=p2)
        db_session.add(proj)
        db_session.commit()
        _login(client, email="scanner@example.com")
        resp = client.get(f"/api/projects/{proj.id}/scan", follow_redirects=False)
        assert resp.status_code == 404

    def test_free_user_scan_limit(self, client, db_session):
        _login(client, email="free_scan@example.com")
        p = make_test_path(1, "scan-limit")
        client.post("/api/projects", data={"name": "limited", "local_path": p}, follow_redirects=False)
        user = db_session.query(User).filter(User.email == "free_scan@example.com").first()
        from datetime import datetime, timezone, timedelta
        for i in range(5):
            s = Scan(project_id=1, user_id=user.id, status="completed",
                     created_at=datetime.now(timezone.utc) - timedelta(hours=i))
            db_session.add(s)
        db_session.commit()
        resp = client.get("/api/projects/1/scan", follow_redirects=False)
        assert resp.status_code == 429

    def test_pro_user_no_scan_limit(self, client, db_session):
        _login(client, email="pro_scan@example.com")
        user = db_session.query(User).filter(User.email == "pro_scan@example.com").first()
        user.tier = "pro"
        db_session.commit()
        p = make_test_path(user.id, "scan-pro")
        client.post("/api/projects", data={"name": "unlimited", "local_path": p}, follow_redirects=False)
        for _ in range(6):
            resp = client.get("/api/projects/1/scan", follow_redirects=False)
            assert resp.status_code == 303

    def test_scan_creates_scan_record(self, client, db_session):
        _login(client, email="scan_record@example.com")
        p = make_test_path(1, "scan-record")
        client.post("/api/projects", data={"name": "recorded", "local_path": p}, follow_redirects=False)
        client.get("/api/projects/1/scan")
        scan = db_session.query(Scan).filter(Scan.project_id == 1).first()
        assert scan is not None
        assert scan.status == "completed"

    def test_project_detail_shows_scans(self, client):
        _login(client)
        p = make_test_path(1, "scan-detail")
        client.post("/api/projects", data={"name": "detail", "local_path": p}, follow_redirects=False)
        client.get("/api/projects/1/scan")
        resp = client.get("/projects/1")
        assert resp.status_code == 200

    def test_project_detail_severity_filter(self, client, db_session):
        from app.database import Vulnerability
        _login(client, email="severity_filter@example.com")
        user = db_session.query(User).filter(User.email == "severity_filter@example.com").first()
        client.post("/api/projects", data={"name": "filter-me"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed")
        db_session.add(scan)
        db_session.commit()
        vuln = Vulnerability(
            scan_id=scan.id, project_id=1, user_id=user.id,
            cve_id="CVE-2023-TEST", severity="critical", package_name="testpkg"
        )
        db_session.add(vuln)
        db_session.commit()
        resp = client.get("/projects/1?severity=critical")
        assert resp.status_code == 200
        assert "CVE-2023-TEST" in resp.text
        resp2 = client.get("/projects/1?severity=low")
        assert "CVE-2023-TEST" not in resp2.text

    def test_export_csv(self, client, db_session):
        _login(client, email="csv_export@example.com")
        user = db_session.query(User).filter(User.email == "csv_export@example.com").first()
        client.post("/api/projects", data={"name": "csv-test"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed")
        db_session.add(scan)
        db_session.commit()
        from app.database import Vulnerability
        vuln = Vulnerability(
            scan_id=scan.id, project_id=1, user_id=user.id,
            cve_id="CVE-2023-CSV", severity="high", package_name="libx"
        )
        db_session.add(vuln)
        db_session.commit()
        resp = client.get("/api/projects/1/export")
        assert resp.status_code == 200
        assert "CVE-2023-CSV" in resp.text

    def test_export_csv_no_scans(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "no-csv"}, follow_redirects=False)
        resp = client.get("/api/projects/1/export")
        assert resp.status_code == 404

    def test_sbom_download_free_user(self, client, db_session):
        _login(client, email="sbom_free@example.com")
        user = db_session.query(User).filter(User.email == "sbom_free@example.com").first()
        client.post("/api/projects", data={"name": "sbom-proj"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed", sbom_json={"bom": "test"})
        db_session.add(scan)
        db_session.commit()
        resp = client.get("/api/projects/1/sbom")
        assert resp.status_code == 403

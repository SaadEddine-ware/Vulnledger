import pytest
from app.database import User, Scan, Project


def _login(client, email="dash_test@example.com", password="secret123"):
    client.post("/register", data={"email": email, "password": password, "full_name": ""}, follow_redirects=False)
    client.post("/login", data={"email": email, "password": password})


class TestDashboard:
    def test_dashboard_no_projects(self, client):
        _login(client)
        resp = client.get("/")
        assert resp.status_code == 200
        assert "No projects yet" in resp.text

    def test_dashboard_with_projects_and_scans(self, client, db_session):
        from datetime import datetime, timezone
        _login(client, email="dash_data@example.com")
        user = db_session.query(User).filter(User.email == "dash_data@example.com").first()
        proj = Project(name="dash-proj", user_id=user.id)
        db_session.add(proj)
        db_session.commit()
        scan = Scan(project_id=proj.id, user_id=user.id, status="completed",
                    vuln_critical=2, vuln_high=1, vuln_medium=3, vuln_low=0,
                    created_at=datetime.now(timezone.utc))
        db_session.add(scan)
        db_session.commit()
        resp = client.get("/")
        assert resp.status_code == 200
        assert "dash-proj" in resp.text

    def test_dashboard_stats(self, client, db_session):
        from datetime import datetime, timezone
        _login(client, email="dash_stats@example.com")
        user = db_session.query(User).filter(User.email == "dash_stats@example.com").first()
        proj = Project(name="stats-proj", user_id=user.id)
        db_session.add(proj)
        db_session.commit()
        scan = Scan(project_id=proj.id, user_id=user.id, status="completed",
                    vuln_critical=5, vuln_high=3, vuln_medium=2, vuln_low=1,
                    created_at=datetime.now(timezone.utc))
        db_session.add(scan)
        db_session.commit()
        resp = client.get("/")
        assert resp.status_code == 200
        assert "5 critical" in resp.text or "5\n          " in resp.text

    def test_dashboard_trend_no_data(self, client):
        _login(client, email="dash_trend_empty@example.com")
        resp = client.get("/")
        assert resp.status_code == 200

    def test_dashboard_trend_with_data(self, client, db_session):
        from datetime import datetime, timezone, timedelta
        _login(client, email="dash_trend@example.com")
        user = db_session.query(User).filter(User.email == "dash_trend@example.com").first()
        proj = Project(name="trend-proj", user_id=user.id)
        db_session.add(proj)
        db_session.commit()
        for i in range(3):
            s = Scan(project_id=proj.id, user_id=user.id, status="completed",
                     vuln_critical=i, vuln_high=0, vuln_medium=0, vuln_low=0,
                     created_at=datetime.now(timezone.utc) - timedelta(days=i))
            db_session.add(s)
        db_session.commit()
        resp = client.get("/")
        assert resp.status_code == 200

    def test_dashboard_no_user_redirects_to_landing(self, client):
        resp = client.get("/", follow_redirects=True)
        assert resp.status_code == 200
        assert "VulnLedger" in resp.text


class TestTemplateEdgeCases:
    def test_payment_success_no_session_id(self, client):
        _login(client, email="pay_edge@example.com")
        resp = client.get("/payment/success")
        assert resp.status_code == 200

    def test_payment_success_invalid_session_id(self, client):
        _login(client, email="pay_inv@example.com")
        resp = client.get("/payment/success?session_id=cs_invalid")
        assert resp.status_code == 200

    def test_project_detail_no_vulns(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "no-vulns"}, follow_redirects=False)
        resp = client.get("/projects/1")
        assert resp.status_code == 200

    def test_project_detail_no_scans(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "no-scans"}, follow_redirects=False)
        resp = client.get("/projects/1")
        assert resp.status_code == 200
        content = resp.text
        assert "No scans yet" in content or "Not scanned yet" in content

    def test_vuln_api_empty(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "empty-vulns"}, follow_redirects=False)
        resp = client.get("/api/projects/1/vulns")
        assert resp.status_code == 200

    def test_vuln_table_with_none_url(self, client, db_session):
        from app.database import Vulnerability, Scan
        _login(client, email="vuln_url@example.com")
        user = db_session.query(User).filter(User.email == "vuln_url@example.com").first()
        client.post("/api/projects", data={"name": "none-url"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed")
        db_session.add(scan)
        db_session.commit()
        vuln = Vulnerability(
            scan_id=scan.id, project_id=1, user_id=user.id,
            cve_id="CVE-2023-NONE", severity="critical", package_name="libx",
            url=None
        )
        db_session.add(vuln)
        db_session.commit()
        resp = client.get("/api/projects/1/vulns")
        assert resp.status_code == 200
        assert "CVE-2023-NONE" in resp.text
        assert 'href="None"' not in resp.text

    def test_profile_page(self, client):
        _login(client, email="profile_view@example.com")
        resp = client.get("/profile")
        assert resp.status_code == 200

    def test_landing_page_no_user(self, client):
        resp = client.get("/")
        assert resp.status_code == 200

    def test_health_endpoint(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_marketing_pages(self, client):
        pages = ["/features", "/pricing", "/compare", "/faq"]
        for path in pages:
            resp = client.get(path)
            assert resp.status_code == 200, f"{path} returned {resp.status_code}"

    def test_feature_detail_pages(self, client):
        slugs = [
            "continuous-monitoring", "dashboard-analytics", "alerts-notifications",
            "team-collaboration", "vex-management", "policy-engine",
            "ci-cd-integration", "api-integrations", "enterprise-security",
            "compliance-reports"
        ]
        for slug in slugs:
            resp = client.get(f"/features/{slug}")
            assert resp.status_code == 200, f"/features/{slug} returned {resp.status_code}"

    def test_feature_detail_unknown(self, client):
        resp = client.get("/features/unknown-slug")
        assert resp.status_code == 404

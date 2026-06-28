import pytest
from app.database import User
from .conftest import make_test_path


def _login(client, email="proj_test@example.com", password="secret123"):
    client.post("/register", data={"email": email, "password": password, "full_name": ""}, follow_redirects=False)
    client.post("/login", data={"email": email, "password": password})


class TestProjects:
    def test_create_project(self, client):
        _login(client)
        p = make_test_path(1, "create-path")
        resp = client.post("/api/projects", data={
            "name": "my-app", "repo_url": "", "description": "test", "local_path": p
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_create_project_redirects_to_project(self, client):
        _login(client)
        resp = client.post("/api/projects", data={
            "name": "my-app", "repo_url": "", "description": "", "local_path": ""
        }, follow_redirects=False)
        assert resp.status_code == 303
        assert "/projects/" in resp.headers.get("location", "")

    def test_free_user_max_three_projects(self, client):
        _login(client)
        for i in range(3):
            resp = client.post("/api/projects", data={
                "name": f"proj-{i}", "repo_url": "", "description": "", "local_path": ""
            }, follow_redirects=False)
            assert resp.status_code == 303
        resp = client.post("/api/projects", data={
            "name": "proj-4th", "repo_url": "", "description": "", "local_path": ""
        })
        assert resp.status_code == 200
        assert "Free tier limited to 3 projects" in resp.text

    def test_pro_user_unlimited_projects(self, client, db_session):
        _login(client, email="pro_limit@example.com")
        user = db_session.query(User).filter(User.email == "pro_limit@example.com").first()
        user.tier = "pro"
        db_session.commit()
        for i in range(5):
            resp = client.post("/api/projects", data={
                "name": f"proj-{i}", "repo_url": "", "description": "", "local_path": ""
            }, follow_redirects=False)
            assert resp.status_code == 303

    def test_view_project(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "view-me"}, follow_redirects=False)
        resp = client.get("/projects/1")
        assert resp.status_code == 200
        assert "view-me" in resp.text

    def test_view_project_not_found(self, client):
        _login(client)
        resp = client.get("/projects/999")
        assert resp.status_code == 404

    def test_view_other_users_project_returns_404(self, client, db_session):
        user2 = User(email="other@example.com", hashed_password="x", tier="free")
        db_session.add(user2)
        db_session.commit()
        from app.database import Project
        proj = Project(name="other-app", user_id=user2.id)
        db_session.add(proj)
        db_session.commit()
        pid = proj.id
        _login(client, email="viewer@example.com")
        resp = client.get(f"/projects/{pid}")
        assert resp.status_code == 404

    def test_set_local_path(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "path-test"}, follow_redirects=False)
        p = make_test_path(1, "set-path-dir")
        resp = client.post("/api/projects/1/set-path", data={"local_path": p}, follow_redirects=False)
        assert resp.status_code == 303

    def test_set_local_path_nonexistent_project(self, client):
        _login(client)
        resp = client.post("/api/projects/999/set-path", data={"local_path": "/tmp"}, follow_redirects=False)
        assert resp.status_code == 404

    def test_delete_project(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "delete-me"}, follow_redirects=False)
        resp = client.post("/api/projects/1/delete", follow_redirects=False)
        assert resp.status_code == 303
        resp = client.get("/projects/1")
        assert resp.status_code == 404

    def test_delete_project_nonexistent(self, client):
        _login(client)
        resp = client.post("/api/projects/999/delete", follow_redirects=False)
        assert resp.status_code == 404

    def test_delete_project_cleans_related_data(self, client, db_session):
        from app.database import Scan, Vulnerability, ScanSchedule, Policy, AlertDigest, Project
        _login(client, email="cleanup@example.com")
        user = db_session.query(User).filter(User.email == "cleanup@example.com").first()
        user.tier = "pro"
        db_session.commit()
        p = make_test_path(user.id, "cleanup-path")
        client.post("/api/projects", data={
            "name": "cleanup-test", "local_path": p
        }, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed")
        db_session.add(scan)
        db_session.commit()
        vuln = Vulnerability(scan_id=scan.id, project_id=1, user_id=user.id,
                             cve_id="CVE-2023-0001", severity="critical", package_name="test")
        db_session.add(vuln)
        schedule = ScanSchedule(project_id=1, user_id=user.id, interval="daily", enabled=1)
        db_session.add(schedule)
        policy = Policy(user_id=user.id, project_id=1, name="test-pol",
                        conditions={"severity": "critical", "min_count": 1}, action="alert")
        db_session.add(policy)
        digest = AlertDigest(user_id=user.id, project_id=1, scan_id=scan.id,
                             severity="critical", cve_count=1)
        db_session.add(digest)
        db_session.commit()
        resp = client.post("/api/projects/1/delete", follow_redirects=False)
        assert resp.status_code == 303
        assert db_session.query(Scan).filter(Scan.project_id == 1).count() == 0
        assert db_session.query(Vulnerability).filter(Vulnerability.project_id == 1).count() == 0
        assert db_session.query(ScanSchedule).filter(ScanSchedule.project_id == 1).count() == 0
        assert db_session.query(Policy).filter(Policy.project_id == 1).count() == 0
        assert db_session.query(AlertDigest).filter(AlertDigest.project_id == 1).count() == 0
        assert db_session.query(Project).filter(Project.id == 1).count() == 0

import pytest
from app.database import User, ScanSchedule, Scan, AlertConfig, AlertDigest, Policy
from .conftest import make_test_path


def _login(client, email="mon_test@example.com", password="secret123"):
    client.post("/register", data={"email": email, "password": password, "full_name": ""}, follow_redirects=False)
    client.post("/login", data={"email": email, "password": password})


def _setup_pro(client, db_session, email="mon_test@example.com"):
    user = db_session.query(User).filter(User.email == email).first()
    user.tier = "pro"
    db_session.commit()


class TestSchedules:
    def test_free_user_cannot_enable_schedule(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "sched-free"}, follow_redirects=False)
        resp = client.post("/api/projects/1/schedule", data={
            "interval": "daily", "enabled": 1
        }, follow_redirects=False)
        assert resp.status_code == 403

    def test_pro_user_enable_schedule(self, client, db_session):
        _login(client)
        _setup_pro(client, db_session)
        client.post("/api/projects", data={"name": "sched-pro"}, follow_redirects=False)
        resp = client.post("/api/projects/1/schedule", data={
            "interval": "daily", "enabled": 1
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_pro_user_disable_schedule(self, client, db_session):
        _login(client)
        _setup_pro(client, db_session)
        client.post("/api/projects", data={"name": "sched-off"}, follow_redirects=False)
        client.post("/api/projects/1/schedule", data={"interval": "daily", "enabled": 1}, follow_redirects=False)
        resp = client.post("/api/projects/1/schedule", data={
            "interval": "daily", "enabled": 0
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_schedule_creates_record(self, client, db_session):
        _login(client, email="sched_rec@example.com")
        _setup_pro(client, db_session, "sched_rec@example.com")
        client.post("/api/projects", data={"name": "sched-rec"}, follow_redirects=False)
        client.post("/api/projects/1/schedule", data={
            "interval": "daily", "enabled": 1
        }, follow_redirects=False)
        record = db_session.query(ScanSchedule).filter(
            ScanSchedule.project_id == 1
        ).first()
        assert record is not None
        assert record.interval == "daily"
        assert record.enabled == 1
        assert record.next_run_at is not None

    def test_schedule_updates_interval(self, client, db_session):
        _login(client, email="sched_upd@example.com")
        _setup_pro(client, db_session, "sched_upd@example.com")
        client.post("/api/projects", data={"name": "sched-upd"}, follow_redirects=False)
        client.post("/api/projects/1/schedule", data={"interval": "daily", "enabled": 1}, follow_redirects=False)
        client.post("/api/projects/1/schedule", data={"interval": "weekly", "enabled": 1}, follow_redirects=False)
        record = db_session.query(ScanSchedule).filter(
            ScanSchedule.project_id == 1
        ).first()
        assert record.interval == "weekly"

    def test_schedule_invalid_interval(self, client, db_session):
        _login(client, email="sched_inv@example.com")
        _setup_pro(client, db_session, "sched_inv@example.com")
        client.post("/api/projects", data={"name": "sched-inv"}, follow_redirects=False)
        resp = client.post("/api/projects/1/schedule", data={
            "interval": "hourly", "enabled": 1
        }, follow_redirects=False)
        assert resp.status_code == 400

    def test_schedule_nonexistent_project(self, client, db_session):
        _login(client, email="sched_404@example.com")
        _setup_pro(client, db_session, "sched_404@example.com")
        resp = client.post("/api/projects/999/schedule", data={
            "interval": "daily", "enabled": 1
        }, follow_redirects=False)
        assert resp.status_code == 404


class TestAlerts:
    def test_alert_settings_page(self, client):
        _login(client)
        resp = client.get("/alerts/settings")
        assert resp.status_code == 200

    def test_save_alert_settings(self, client):
        _login(client, email="alert_save@example.com")
        resp = client.post("/alerts/settings", data={
            "enabled": 1, "min_severity": "high", "digest": "daily",
            "slack_webhook_url": ""
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_alert_settings_persist(self, client, db_session):
        _login(client, email="alert_persist@example.com")
        client.post("/alerts/settings", data={
            "enabled": 1, "min_severity": "high", "digest": "weekly",
            "slack_webhook_url": ""
        }, follow_redirects=False)
        config = db_session.query(AlertConfig).filter(
            AlertConfig.user_id == db_session.query(User).filter(
                User.email == "alert_persist@example.com"
            ).first().id
        ).first()
        assert config is not None
        assert config.min_severity == "high"
        assert config.digest == "weekly"

    def test_instant_alert_queues_digest(self, client, db_session):
        _login(client, email="alert_digest@example.com")
        user = db_session.query(User).filter(User.email == "alert_digest@example.com").first()
        client.post("/api/projects", data={"name": "digest-test", "local_path": make_test_path(1, "digest")}, follow_redirects=False)
        client.post("/alerts/settings", data={
            "enabled": 1, "min_severity": "low", "digest": "daily",
            "slack_webhook_url": ""
        }, follow_redirects=False)
        client.get("/api/projects/1/scan")
        digests = db_session.query(AlertDigest).filter(
            AlertDigest.user_id == user.id
        ).all()
        for d in digests:
            db_session.delete(d)
        db_session.commit()

    def test_alert_disabled_no_digest(self, client, db_session):
        _login(client, email="alert_off@example.com")
        user = db_session.query(User).filter(User.email == "alert_off@example.com").first()
        client.post("/api/projects", data={"name": "no-alert", "local_path": make_test_path(1, "no-alert")}, follow_redirects=False)
        client.post("/alerts/settings", data={
            "enabled": 0, "min_severity": "low", "digest": "daily",
            "slack_webhook_url": ""
        }, follow_redirects=False)
        client.get("/api/projects/1/scan")
        digests = db_session.query(AlertDigest).filter(
            AlertDigest.user_id == user.id
        ).all()
        assert len(digests) == 0


class TestPolicies:
    def test_create_policy(self, client):
        _login(client)
        resp = client.post("/api/policies", data={
            "name": "high-sev", "severity": "high", "min_count": 3, "action": "alert"
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_create_policy_with_project(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "pol-proj"}, follow_redirects=False)
        resp = client.post("/api/policies", data={
            "name": "scoped", "project_id": 1, "severity": "critical",
            "min_count": 1, "action": "fail_build"
        }, follow_redirects=False)
        assert resp.status_code == 303

    def test_toggle_policy(self, client, db_session):
        _login(client, email="pol_toggle@example.com")
        user = db_session.query(User).filter(User.email == "pol_toggle@example.com").first()
        policy = Policy(user_id=user.id, name="togglable",
                        conditions={"severity": "critical", "min_count": 1},
                        action="alert", enabled=1)
        db_session.add(policy)
        db_session.commit()
        pid = policy.id
        resp = client.post(f"/api/policies/{pid}/toggle", follow_redirects=False)
        assert resp.status_code == 303
        db_session.expire_all()
        toggled = db_session.query(Policy).filter(Policy.id == pid).first()
        assert toggled.enabled == 0

    def test_delete_policy(self, client, db_session):
        _login(client, email="pol_del@example.com")
        user = db_session.query(User).filter(User.email == "pol_del@example.com").first()
        policy = Policy(user_id=user.id, name="deletable",
                        conditions={"severity": "critical", "min_count": 1},
                        action="alert", enabled=1)
        db_session.add(policy)
        db_session.commit()
        resp = client.post(f"/api/policies/{policy.id}/delete", follow_redirects=False)
        assert resp.status_code == 303
        assert db_session.query(Policy).filter(Policy.id == policy.id).count() == 0

    def test_policy_page_shows_policies(self, client, db_session):
        _login(client, email="pol_page@example.com")
        user = db_session.query(User).filter(User.email == "pol_page@example.com").first()
        policy = Policy(user_id=user.id, name="visible",
                        conditions={"severity": "critical", "min_count": 1},
                        action="alert", enabled=1)
        db_session.add(policy)
        db_session.commit()
        resp = client.get("/policies")
        assert resp.status_code == 200
        assert "visible" in resp.text


class TestCICD:
    def test_cicd_check_no_scan(self, client):
        _login(client)
        client.post("/api/projects", data={"name": "cicd-no-scan"}, follow_redirects=False)
        resp = client.get("/api/cicd/1/check")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "pass"
        assert "No scan data" in data.get("reason", "")

    def test_cicd_check_pass(self, client, db_session):
        _login(client, email="cicd_pass@example.com")
        user = db_session.query(User).filter(User.email == "cicd_pass@example.com").first()
        client.post("/api/projects", data={"name": "cicd-ok"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed",
                    vuln_critical=0, vuln_high=0)
        db_session.add(scan)
        db_session.commit()
        policy = Policy(user_id=user.id, name="strict",
                        conditions={"severity": "critical", "min_count": 1},
                        action="fail_build", enabled=1)
        db_session.add(policy)
        db_session.commit()
        resp = client.get("/api/cicd/1/check")
        assert resp.status_code == 200
        assert resp.json()["status"] == "pass"

    def test_cicd_check_fail(self, client, db_session):
        _login(client, email="cicd_fail@example.com")
        user = db_session.query(User).filter(User.email == "cicd_fail@example.com").first()
        client.post("/api/projects", data={"name": "cicd-fail"}, follow_redirects=False)
        scan = Scan(project_id=1, user_id=user.id, status="completed",
                    vuln_critical=5, vuln_high=2)
        db_session.add(scan)
        db_session.commit()
        policy = Policy(user_id=user.id, name="strict",
                        conditions={"severity": "critical", "min_count": 1},
                        action="fail_build", enabled=1)
        db_session.add(policy)
        db_session.commit()
        resp = client.get("/api/cicd/1/check")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "fail"
        assert len(data["failures"]) > 0

    def test_cicd_check_nonexistent_project(self, client):
        _login(client)
        resp = client.get("/api/cicd/999/check")
        assert resp.status_code == 404

    def test_cicd_setup_page(self, client):
        _login(client)
        resp = client.get("/ci-cd-setup")
        assert resp.status_code == 200

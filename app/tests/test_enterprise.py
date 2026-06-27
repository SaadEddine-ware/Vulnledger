import pytest
from datetime import datetime, timezone
from app.database import User, Project, Team, TeamMember, CustomRole, ApiKey, DataRetention, Scan, Vulnerability
from app.auth import hash_password, create_access_token


def _create_user(db, email="admin@test.com", pw="secret123", tier="enterprise", **kw):
    u = User(email=email, hashed_password=hash_password(pw), tier=tier, **kw)
    u.onboarding_done = 1
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, db_session, email="admin@test.com"):
    user = db_session.query(User).filter(User.email == email).first()
    assert user is not None
    token = create_access_token(user.id)
    client.cookies.set("session", token)


def _make_team(db, owner, name="Acme Corp"):
    team = Team(name=name, owner_id=owner.id)
    db.add(team)
    db.commit()
    db.refresh(team)
    tm = TeamMember(team_id=team.id, user_id=owner.id, role="admin", accepted_at=datetime.now(timezone.utc))
    db.add(tm)
    db.commit()
    return team


class TestCompliance:
    def test_compliance_page_no_teams(self, client, db_session):
        u = _create_user(db_session)
        _login(client, db_session)
        r = client.get("/enterprise/compliance")
        assert r.status_code == 200
        assert b"No teams" in r.content or b"Team" in r.content

    def test_compliance_page_with_teams(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.get("/enterprise/compliance")
        assert r.status_code == 200
        assert team.name.encode() in r.content

    def test_compliance_report_generation(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        proj = Project(name="Web App", user_id=u.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session)
        r = client.get(f"/enterprise/compliance/report/{team.id}?framework=soc2")
        assert r.status_code == 200
        assert b"SOC 2" in r.content
        assert b"Web App" in r.content

    def test_compliance_report_invalid_framework(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.get(f"/enterprise/compliance/report/{team.id}?framework=invalid")
        assert r.status_code == 400

    def test_compliance_report_not_member(self, client, db_session):
        u = _create_user(db_session)
        u2 = _create_user(db_session, email="other@test.com")
        team = _make_team(db_session, u)
        _login(client, db_session, email="other@test.com")
        r = client.get(f"/enterprise/compliance/report/{team.id}?framework=soc2")
        assert r.status_code == 403


class TestCustomRoles:
    def test_create_custom_role(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.post("/api/enterprise/roles", data={
            "team_id": team.id, "name": "Auditor", "permissions": "view, export",
        }, follow_redirects=False)
        assert r.status_code == 303
        role = db_session.query(CustomRole).filter(CustomRole.team_id == team.id).first()
        assert role is not None
        assert role.name == "Auditor"
        assert role.permissions == ["view", "export"]

    def test_create_role_invalid_permission(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.post("/api/enterprise/roles", data={
            "team_id": team.id, "name": "Hacker", "permissions": "hack, destroy",
        }, follow_redirects=False)
        assert r.status_code == 400

    def test_non_admin_cannot_create_role(self, client, db_session):
        u_owner = _create_user(db_session, email="owner@test.com")
        u_member = _create_user(db_session, email="dev@test.com")
        team = _make_team(db_session, u_owner)
        tm = TeamMember(team_id=team.id, user_id=u_member.id, role="member", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post("/api/enterprise/roles", data={
            "team_id": team.id, "name": "Auditor", "permissions": "view",
        }, follow_redirects=False)
        assert r.status_code == 403

    def test_delete_custom_role(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        role = CustomRole(team_id=team.id, name="Auditor", permissions=["view"])
        db_session.add(role)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/enterprise/roles/{role.id}/delete", follow_redirects=False)
        assert r.status_code == 303
        assert db_session.query(CustomRole).filter(CustomRole.id == role.id).count() == 0

    def test_roles_page(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        role = CustomRole(team_id=team.id, name="Auditor", permissions=["view", "export"])
        db_session.add(role)
        db_session.commit()
        _login(client, db_session)
        r = client.get("/enterprise/roles")
        assert r.status_code == 200
        assert b"Auditor" in r.content
        assert b"view" in r.content


class TestAPIKeys:
    def test_create_api_key(self, client, db_session):
        u = _create_user(db_session)
        _login(client, db_session)
        r = client.post("/api/enterprise/api-keys", data={"name": "CI Key", "team_id": 0}, follow_redirects=False)
        assert r.status_code == 200
        assert b"vl_" in r.content
        api_key = db_session.query(ApiKey).filter(ApiKey.user_id == u.id).first()
        assert api_key is not None
        assert api_key.name == "CI Key"
        assert api_key.key_prefix == api_key.key_prefix
        assert api_key.key_hash is not None

    def test_create_team_scoped_key(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.post("/api/enterprise/api-keys", data={"name": "Team Key", "team_id": team.id}, follow_redirects=False)
        assert r.status_code == 200
        api_key = db_session.query(ApiKey).filter(ApiKey.user_id == u.id).first()
        assert api_key.team_id == team.id

    def test_revoke_api_key(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        key = ApiKey(user_id=u.id, name="Old Key", key_prefix="vl_testabc", key_hash="abc123")
        db_session.add(key)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/enterprise/api-keys/{key.id}/revoke", follow_redirects=False)
        assert r.status_code == 303
        db_session.refresh(key)
        assert key.revoked == 1

    def test_api_keys_page(self, client, db_session):
        u = _create_user(db_session)
        key = ApiKey(user_id=u.id, name="My Key", key_prefix="vl_testabc", key_hash="abc123")
        db_session.add(key)
        db_session.commit()
        _login(client, db_session)
        r = client.get("/enterprise/api-keys")
        assert r.status_code == 200
        assert b"My Key" in r.content


class TestDataRetention:
    def test_set_retention(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.post("/api/enterprise/retention", data={
            "team_id": team.id, "scan_retention_days": 30, "vuln_retention_days": 60,
        }, follow_redirects=False)
        assert r.status_code == 303
        cfg = db_session.query(DataRetention).filter(DataRetention.team_id == team.id).first()
        assert cfg is not None
        assert cfg.scan_retention_days == 30
        assert cfg.vuln_retention_days == 60

    def test_update_retention(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        cfg = DataRetention(team_id=team.id, scan_retention_days=90, vuln_retention_days=180)
        db_session.add(cfg)
        db_session.commit()
        _login(client, db_session)
        r = client.post("/api/enterprise/retention", data={
            "team_id": team.id, "scan_retention_days": 45, "vuln_retention_days": 90,
        }, follow_redirects=False)
        assert r.status_code == 303
        db_session.refresh(cfg)
        assert cfg.scan_retention_days == 45
        assert cfg.vuln_retention_days == 90

    def test_non_admin_cannot_set_retention(self, client, db_session):
        u_owner = _create_user(db_session, email="owner@test.com")
        u_member = _create_user(db_session, email="dev@test.com")
        team = _make_team(db_session, u_owner)
        tm = TeamMember(team_id=team.id, user_id=u_member.id, role="member", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post("/api/enterprise/retention", data={
            "team_id": team.id, "scan_retention_days": 30, "vuln_retention_days": 60,
        }, follow_redirects=False)
        assert r.status_code == 403

    def test_retention_page(self, client, db_session):
        u = _create_user(db_session)
        team = _make_team(db_session, u)
        _login(client, db_session)
        r = client.get("/enterprise/retention")
        assert r.status_code == 200
        assert team.name.encode() in r.content

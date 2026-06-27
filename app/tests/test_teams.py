import pytest
from datetime import datetime, timezone
from app.database import User, Project, Team, TeamMember, AuditLog
from app.auth import hash_password, create_access_token


def _create_user(db, email="admin@test.com", pw="secret123", tier="pro", **kw):
    u = User(email=email, hashed_password=hash_password(pw), tier=tier, **kw)
    u.onboarding_done = 1
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, db_session, email="admin@test.com"):
    """Log in by setting the session cookie directly on the test client."""
    user = db_session.query(User).filter(User.email == email).first()
    assert user is not None, f"User {email} not found"
    token = create_access_token(user.id)
    client.cookies.set("session", token)



class TestTeamCreate:
    def test_free_user_cannot_create_team(self, client, db_session):
        u = _create_user(db_session, tier="free")
        _login(client, db_session)
        r = client.post("/api/teams", data={"name": "My Team"}, follow_redirects=False)
        assert r.status_code == 200
        assert b"requires Pro" in r.content or b"Upgrade" in r.content

    def test_pro_user_can_create_team(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        _login(client, db_session)
        r = client.post("/api/teams", data={"name": "My Team"}, follow_redirects=False)
        assert r.status_code == 303
        team = db_session.query(Team).filter(Team.owner_id == u.id).first()
        assert team is not None
        assert team.name == "My Team"
        membership = db_session.query(TeamMember).filter(TeamMember.user_id == u.id).first()
        assert membership is not None
        assert membership.role == "admin"

    def test_team_list_page(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.get("/teams")
        assert r.status_code == 200
        assert b"Alpha" in r.content

    def test_team_dashboard(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.get(f"/team/{team.id}")
        assert r.status_code == 200
        assert b"Alpha" in r.content

    def test_team_dashboard_not_member(self, client, db_session):
        u1 = _create_user(db_session, email="owner@test.com", tier="pro")
        u2 = _create_user(db_session, email="other@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u1.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u1.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="other@test.com")
        r = client.get(f"/team/{team.id}")
        assert r.status_code == 403


class TestTeamInvite:
    def test_invite_member(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_admin.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/invite", data={"email": "dev@test.com", "role": "member"}, follow_redirects=False)
        assert r.status_code == 303
        invite = db_session.query(TeamMember).filter(TeamMember.user_id == u_member.id).first()
        assert invite is not None
        assert invite.accepted_at is None
        assert invite.token is not None

    def test_invite_accept(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_dev = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_dev.id, role="member", invited_by=u_admin.id,
                         token="test-token-123")
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post("/api/team/invite/test-token-123/accept", follow_redirects=False)
        assert r.status_code == 303
        accepted = db_session.query(TeamMember).filter(TeamMember.user_id == u_dev.id).first()
        assert accepted.accepted_at is not None
        assert accepted.token is None

    def test_invite_accept_wrong_user(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_dev = _create_user(db_session, email="dev@test.com", tier="pro")
        u_hacker = _create_user(db_session, email="hacker@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_dev.id, role="member", invited_by=u_admin.id,
                         token="test-token-123")
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="hacker@test.com")
        r = client.post("/api/team/invite/test-token-123/accept", follow_redirects=False)
        assert r.status_code == 403

    def test_invite_accept_page(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_dev = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_dev.id, role="member", invited_by=u_admin.id,
                         token="test-token-123")
        db_session.add(tm)
        db_session.commit()
        r = client.get("/team/invite/test-token-123")
        assert r.status_code == 200
        assert b"Alpha" in r.content

    def test_invite_accept_page_invalid(self, client, db_session):
        r = client.get("/team/invite/invalid-token")
        assert r.status_code == 200
        assert b"Invalid" in r.content

    def test_duplicate_invite_blocked(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_dev = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_admin.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        client.post(f"/api/team/{team.id}/invite", data={"email": "dev@test.com", "role": "member"}, follow_redirects=False)
        r = client.post(f"/api/team/{team.id}/invite", data={"email": "dev@test.com", "role": "member"}, follow_redirects=False)
        assert r.status_code == 400

    def test_invite_nonexistent_user(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_admin.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/invite", data={"email": "ghost@test.com", "role": "member"}, follow_redirects=False)
        assert r.status_code == 404


class TestTeamMemberManagement:
    def test_remove_member(self, client, db_session):
        u_admin = _create_user(db_session, email="admin@test.com", tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_admin.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="member" if uid != u_admin.id else "admin",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/members/{u_member.id}/remove", follow_redirects=False)
        assert r.status_code == 303
        assert db_session.query(TeamMember).filter(TeamMember.user_id == u_member.id).count() == 0

    def test_cannot_remove_owner(self, client, db_session):
        u_admin = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_admin.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/members/{u_admin.id}/remove", follow_redirects=False)
        assert r.status_code == 400

    def test_change_role(self, client, db_session):
        u_admin = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_admin.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_admin.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="member" if uid != u_admin.id else "admin",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/members/{u_member.id}/role",
                        data={"new_role": "viewer"}, follow_redirects=False)
        assert r.status_code == 303
        updated = db_session.query(TeamMember).filter(TeamMember.user_id == u_member.id).first()
        assert updated.role == "viewer"

    def test_leave_team(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post(f"/api/team/{team.id}/leave", follow_redirects=False)
        assert r.status_code == 303
        assert db_session.query(TeamMember).filter(TeamMember.user_id == u_member.id).count() == 0

    def test_owner_cannot_leave(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_owner.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/leave", follow_redirects=False)
        assert r.status_code == 400

    def test_delete_team(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/delete", follow_redirects=False)
        assert r.status_code == 303
        assert db_session.query(Team).count() == 0
        assert db_session.query(TeamMember).count() == 0

    def test_non_owner_cannot_delete(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post(f"/api/team/{team.id}/delete", follow_redirects=False)
        assert r.status_code == 403


class TestTeamSettings:
    def test_update_name(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post(f"/api/team/{team.id}/settings", data={"name": "Beta"}, follow_redirects=False)
        assert r.status_code == 303
        db_session.refresh(team)
        assert team.name == "Beta"

    def test_settings_page(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.get(f"/team/{team.id}/settings")
        assert r.status_code == 200
        assert b"Alpha" in r.content

    def test_non_admin_cannot_settings(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.get(f"/team/{team.id}/settings")
        assert r.status_code == 403


class TestTeamProjects:
    def test_create_team_project(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session)
        r = client.post("/api/projects", data={"name": "Team Proj", "team_id": team.id}, follow_redirects=False)
        assert r.status_code == 303
        proj = db_session.query(Project).filter(Project.name == "Team Proj").first()
        assert proj is not None
        assert proj.team_id == team.id

    def test_team_member_can_view_team_project(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        proj = Project(name="Shared", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.get(f"/projects/{proj.id}")
        assert r.status_code == 200
        assert b"Shared" in r.content

    def test_viewer_can_view_team_project(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_viewer = _create_user(db_session, email="viewer@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_viewer.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "viewer",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        proj = Project(name="Shared", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="viewer@test.com")
        r = client.get(f"/projects/{proj.id}")
        assert r.status_code == 200
        assert b"Shared" in r.content

    def test_team_project_not_visible_to_outsider(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_outsider = _create_user(db_session, email="outsider@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_owner.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        proj = Project(name="Secret", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="outsider@test.com")
        r = client.get(f"/projects/{proj.id}")
        assert r.status_code == 404

    def test_team_admin_can_delete_team_project(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        u_admin2 = _create_user(db_session, email="admin2@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id, u_admin2.id):
            role = "admin" if uid in (u_owner.id, u_admin2.id) else "member"
            tm = TeamMember(team_id=team.id, user_id=uid, role=role,
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        proj = Project(name="Shared", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="admin2@test.com")
        r = client.post(f"/api/projects/{proj.id}/delete", follow_redirects=False)
        assert r.status_code == 303
        assert db_session.query(Project).filter(Project.id == proj.id).count() == 0

    def test_member_cannot_delete_team_project(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        proj = Project(name="Shared", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.post(f"/api/projects/{proj.id}/delete", follow_redirects=False)
        assert r.status_code == 403

    def test_team_project_appears_in_dashboard(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_member = _create_user(db_session, email="dev@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        for uid in (u_owner.id, u_member.id):
            tm = TeamMember(team_id=team.id, user_id=uid, role="admin" if uid == u_owner.id else "member",
                             accepted_at=datetime.now(timezone.utc))
            db_session.add(tm)
        db_session.commit()
        proj = Project(name="Shared", user_id=u_owner.id, team_id=team.id)
        db_session.add(proj)
        db_session.commit()
        _login(client, db_session, email="dev@test.com")
        r = client.get("/")
        assert r.status_code == 200
        assert b"Shared" in r.content


class TestAuditLog:
    def test_audit_log_page(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        team = Team(name="Alpha", owner_id=u.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.add(AuditLog(team_id=team.id, user_id=u.id, action="team.created", resource_type="team",
                                 resource_id=team.id, details={"name": "Alpha"}))
        db_session.commit()
        _login(client, db_session)
        r = client.get(f"/team/{team.id}/audit")
        assert r.status_code == 200
        assert b"team.created" in r.content

    def test_audit_log_only_for_members(self, client, db_session):
        u_owner = _create_user(db_session, tier="pro")
        u_outsider = _create_user(db_session, email="outsider@test.com", tier="pro")
        team = Team(name="Alpha", owner_id=u_owner.id)
        db_session.add(team)
        db_session.commit()
        tm = TeamMember(team_id=team.id, user_id=u_owner.id, role="admin", accepted_at=datetime.now(timezone.utc))
        db_session.add(tm)
        db_session.commit()
        _login(client, db_session, email="outsider@test.com")
        r = client.get(f"/team/{team.id}/audit")
        assert r.status_code == 403


class TestTeamCreatePage:
    def test_create_team_page_renders(self, client, db_session):
        u = _create_user(db_session, tier="pro")
        _login(client, db_session)
        r = client.get("/teams/create")
        assert r.status_code == 200
        assert b"Create" in r.content

import pytest


class TestAuth:
    def test_register_success(self, client):
        resp = client.post("/register", data={
            "email": "new@example.com", "password": "secret123", "full_name": "Test User"
        }, follow_redirects=False)
        assert resp.status_code == 303
        assert "session=" in resp.headers.get("set-cookie", "")

    def test_register_duplicate_email(self, client, db_session):
        from app.database import User
        user = User(email="dup@example.com", hashed_password="x", tier="free")
        db_session.add(user)
        db_session.commit()
        resp = client.post("/register", data={
            "email": "dup@example.com", "password": "secret123", "full_name": ""
        })
        assert resp.status_code == 200
        assert "Email already registered" in resp.text

    def test_register_empty_password(self, client):
        resp = client.post("/register", data={
            "email": "nopass@example.com", "password": "", "full_name": ""
        })
        assert resp.status_code == 200
        assert "Password must be at least 6 characters" in resp.text

    def test_register_short_password(self, client):
        resp = client.post("/register", data={
            "email": "short@example.com", "password": "abc", "full_name": ""
        })
        assert resp.status_code == 200
        assert "at least 6 characters" in resp.text

    def test_register_invalid_email(self, client):
        resp = client.post("/register", data={
            "email": "not-an-email", "password": "secret123", "full_name": ""
        })
        assert resp.status_code == 200
        assert "Invalid email address" in resp.text

    def test_login_success(self, client):
        client.post("/register", data={
            "email": "login@example.com", "password": "secret123", "full_name": ""
        }, follow_redirects=False)
        resp = client.post("/login", data={
            "email": "login@example.com", "password": "secret123"
        }, follow_redirects=False)
        assert resp.status_code == 303
        assert "session=" in resp.headers.get("set-cookie", "")

    def test_login_wrong_password(self, client):
        client.post("/register", data={
            "email": "wrongpw@example.com", "password": "secret123", "full_name": ""
        })
        resp = client.post("/login", data={
            "email": "wrongpw@example.com", "password": "wrong"
        })
        assert resp.status_code == 200
        assert "Invalid email or password" in resp.text

    def test_login_disabled_account(self, client, db_session):
        from app.database import User
        client.post("/register", data={
            "email": "disabled@example.com", "password": "secret123", "full_name": ""
        })
        user = db_session.query(User).filter(User.email == "disabled@example.com").first()
        user.is_active = 0
        db_session.commit()
        resp = client.post("/login", data={
            "email": "disabled@example.com", "password": "secret123"
        })
        assert resp.status_code == 200
        assert "Account is disabled" in resp.text

    def test_login_nonexistent_email(self, client):
        resp = client.post("/login", data={
            "email": "nobody@example.com", "password": "secret123"
        })
        assert resp.status_code == 200
        assert "Invalid email or password" in resp.text

    def test_logout(self, client):
        client.post("/register", data={
            "email": "logout@example.com", "password": "secret123", "full_name": ""
        }, follow_redirects=False)
        client.post("/login", data={
            "email": "logout@example.com", "password": "secret123"
        }, follow_redirects=False)
        resp = client.get("/logout", follow_redirects=False)
        assert resp.status_code == 303
        cookie = resp.headers.get("set-cookie", "")
        assert 'session=' in cookie and ('max-age=0' in cookie.lower() or 'expires=' in cookie.lower())

    def test_protected_route_without_auth(self, client):
        resp = client.get("/profile")
        assert resp.status_code == 401

    def test_protected_route_with_auth(self, client):
        client.post("/register", data={
            "email": "auth@example.com", "password": "secret123", "full_name": ""
        }, follow_redirects=False)
        client.post("/login", data={
            "email": "auth@example.com", "password": "secret123"
        })
        resp = client.get("/profile")
        assert resp.status_code == 200

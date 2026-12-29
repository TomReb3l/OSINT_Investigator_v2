"""FIX-06 regression tests: the OpenAPI schema must not be exposed.

/openapi.json used to be served to anonymous clients and listed every route
(including admin/backup/restore endpoints) and request/response model."""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix06-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main  # noqa: E402

SCHEMA_URLS = ("/openapi.json", "/openapi.yaml", "/api/openapi.json",
               "/docs", "/docs/oauth2-redirect", "/redoc", "/api/docs",
               "/api/redoc", "/swagger.json", "/api/schema")
USERS = {"f6admin": "admin", "f6inv": "investigator", "f6view": "viewer"}


class OpenApiNotExposed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix06-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        for name, role in USERS.items():
            auth.create_user(name, f"{name}-password-123", role)
        cls.anonymous = TestClient(main.app)
        cls.anonymous.__enter__()
        cls.addClassCleanup(cls.anonymous.__exit__, None, None, None)
        cls.clients = {}
        for name in USERS:
            c = TestClient(main.app)
            c.__enter__()
            cls.addClassCleanup(c.__exit__, None, None, None)
            assert c.post("/api/auth/login", json={
                "username": name, "password": f"{name}-password-123"}
            ).status_code == 200
            cls.clients[name] = c

    def assert_not_exposed(self, client, who):
        for url in SCHEMA_URLS:
            for method in ("get", "head"):
                r = getattr(client, method)(url)
                self.assertEqual(r.status_code, 404, (who, method, url))
            body = client.get(url).text
            for marker in ('"openapi"', '"paths"', "swagger", "/api/admin"):
                self.assertNotIn(marker, body, (who, url, marker))

    def test_anonymous_cannot_read_schema_or_docs(self):
        self.assert_not_exposed(self.anonymous, "anonymous")

    def test_no_role_can_read_schema_or_docs(self):
        for name, client in self.clients.items():
            self.assert_not_exposed(client, name)

    def test_application_is_configured_without_schema_routes(self):
        self.assertIsNone(main.app.openapi_url)
        self.assertIsNone(main.app.docs_url)
        self.assertIsNone(main.app.redoc_url)
        paths = {getattr(route, "path", "") for route in main.app.routes}
        for url in ("/openapi.json", "/docs", "/redoc",
                    "/docs/oauth2-redirect"):
            self.assertNotIn(url, paths)

    def test_error_response_does_not_reveal_routes(self):
        r = self.anonymous.get("/openapi.json")
        self.assertLessEqual(len(r.content), 200)
        self.assertEqual(r.json(), {"detail": r.json()["detail"]})

    def test_application_and_authorization_are_unaffected(self):
        self.assertEqual(self.anonymous.get("/api/health").status_code, 200)
        self.assertEqual(self.anonymous.get("/api/cases").status_code, 401)
        self.assertEqual(self.clients["f6inv"].get("/api/me").status_code, 200)
        self.assertEqual(self.clients["f6admin"].get("/api/users").status_code, 200)
        self.assertEqual(self.clients["f6inv"].get("/api/users").status_code, 403)
        self.assertEqual(self.anonymous.get("/").status_code, 200)

    def test_schema_can_still_be_generated_in_process(self):
        # Offline contract tooling is unaffected; only HTTP exposure is gone.
        schema = main.app.openapi()
        self.assertIn("/api/health", schema["paths"])


if __name__ == "__main__":
    unittest.main()

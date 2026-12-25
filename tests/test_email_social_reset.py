"""v2.6.1 tests: email -> social parsing, Gmail variants, reset_admin CLI.

Network is mocked; the reset flow uses a temporary DATA_DIR.
"""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-test261-"))

from app import i18n, social  # noqa: E402
import reset_admin  # noqa: E402


GRAVATAR = {"entry": [{
    "displayName": "Beau Lebens",
    "preferredUsername": "beau",
    "profileUrl": "https://gravatar.com/beau",
    "aboutMe": "Lead of WooCommerce",
    "currentLocation": "Golden, CO",
    "job_title": "Lead",
    "company": "Automattic",
    "emails": [{"primary": "true", "value": "beau@automattic.com"}],
    "accounts": [
        {"domain": "x.com", "display": "@beaulebens",
         "url": "https://x.com/beaulebens", "username": "beaulebens",
         "verified": True, "name": "X", "is_hidden": False},
        {"domain": "linkedin.com", "display": "beaulebens",
         "url": "https://www.linkedin.com/in/beaulebens",
         "username": "beaulebens", "verified": False,
         "name": "LinkedIn", "is_hidden": False},
        {"domain": "facebook.com", "display": "hidden",
         "url": "https://facebook.com/hidden", "username": "hidden",
         "verified": True, "name": "Facebook", "is_hidden": True},
    ],
    "urls": [{"value": "https://beau.blog/about", "title": "Blog"}],
}]}


class GravatarSocialTests(unittest.TestCase):
    def test_verified_accounts_and_entities(self):
        items, entities = social.parse_gravatar_social(GRAVATAR)
        labels = [i["label"] for i in items]
        self.assertIn("Συνδεδεμένο social — X", labels)
        self.assertIn("Συνδεδεμένο social — LinkedIn", labels)
        self.assertNotIn("Συνδεδεμένο social — Facebook", labels)  # hidden
        x_item = next(i for i in items if i["label"].endswith("— X"))
        self.assertEqual(x_item["status"], "found")
        self.assertIn("επιβεβαιωμένο από Gravatar", x_item["value"])
        li_item = next(i for i in items if "LinkedIn" in i["label"])
        self.assertEqual(li_item["status"], "possible")
        self.assertIn({"type": "username", "value": "beaulebens"}, entities)
        # v2.31.10: profile-link domain kept for display, never a pivot
        blog = next(e for e in entities if e.get("value") == "beau.blog")
        self.assertEqual(blog["type"], "domain")
        self.assertIs(blog["pivot"], False)
        # The profile email list is not echoed as a finding.
        self.assertFalse(any("beau@automattic.com" in str(i.get("value"))
                             for i in items))

    def test_gmail_variants(self):
        self.assertEqual(social.gmail_variants("john.doe+shop@gmail.com"),
                         ["johndoe@gmail.com", "john.doe@gmail.com"])
        self.assertEqual(social.gmail_variants("john@example.com"), [])

    def test_en_translation_of_section(self):
        self.assertEqual(
            i18n.translate_text("Συνδεδεμένα social (email)", "en"),
            "Linked social accounts (email)")
        self.assertEqual(
            i18n.translate_text(
                "beaulebens · βεβαιότητα: επιβεβαιωμένο από Gravatar", "en"),
            "beaulebens · confidence: verified by Gravatar")


class _FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class _FakeClient:
    def __init__(self, *a, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, url, params=None, headers=None):
        if "api.github.com/search/users" in url:
            return _FakeResponse(200, {"total_count": 2, "items": [
                {"login": "realuser", "html_url": "https://github.com/realuser"},
                {"login": "falsepos", "html_url": "https://github.com/falsepos"},
            ]})
        if url.endswith("/users/realuser"):
            return _FakeResponse(200, {"login": "realuser",
                                       "email": "person@example.com"})
        if url.endswith("/users/falsepos"):
            return _FakeResponse(200, {"login": "falsepos", "email": None})
        if "keybase.io" in url:
            return _FakeResponse(200, {"status": {"code": 0}, "them": [{
                "basics": {"username": "kbuser"},
                "proofs_summary": {"all": [{"proof_type": "github"}]},
            }]})
        return _FakeResponse(404, {})


class EmailSocialItemsTests(unittest.TestCase):
    def test_github_verification_and_keybase_domain(self):
        caveats = []
        with mock.patch.object(social.httpx, "AsyncClient", _FakeClient):
            items, entities, sources = asyncio.run(
                social.email_social_items("person@example.com", "example.com",
                                          False, caveats))
        github = [i for i in items if "GitHub" in i["label"]]
        self.assertEqual(len(github), 2)
        self.assertEqual(github[0]["status"], "found")
        self.assertIn("ισχυρή ένδειξη", github[0]["value"])
        self.assertEqual(github[1]["status"], "possible")
        keybase = [i for i in items if "Keybase" in i["label"]]
        self.assertEqual(len(keybase), 1)
        self.assertIn("kbuser", keybase[0]["value"])
        self.assertIn({"type": "username", "value": "realuser"}, entities)
        self.assertTrue(any("Holehe" in str(i.get("value")) for i in items))


class ResetAdminTests(unittest.TestCase):
    def test_reset_flow_sessions_and_audit(self):
        from app import auth, db
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            with mock.patch.dict(os.environ, {"DATA_DIR": tmp}):
                db.init_db()
                user = auth.create_user("reb3ladmin", "old-password-1",
                                        "admin")
                token = auth.create_session(user["id"])
                self.assertIsNotNone(auth.user_for_token(token))
                cut = reset_admin.reset_password("reb3ladmin",
                                                 "new-password-2")
                self.assertEqual(cut, 1)
                self.assertIsNone(auth.user_for_token(token))
                self.assertIsNone(auth.authenticate("reb3ladmin",
                                                    "old-password-1"))
                self.assertIsNotNone(auth.authenticate("reb3ladmin",
                                                       "new-password-2"))
                users = reset_admin.list_users()
                self.assertEqual(users[0]["username"], "reb3ladmin")
                self.assertEqual(users[0]["role"], "admin")
                with db.connect() as conn:
                    rows = conn.execute(
                        "SELECT action, details FROM audit_log").fetchall()
                self.assertTrue(any(r["action"] == "password_reset"
                                    for r in rows))
                self.assertFalse(any("new-password-2" in (r["details"] or "")
                                     for r in rows))
                with self.assertRaises(LookupError):
                    reset_admin.reset_password("nobody", "long-enough-1")
                with self.assertRaises(ValueError):
                    reset_admin.reset_password("reb3ladmin", "short")


if __name__ == "__main__":
    unittest.main()

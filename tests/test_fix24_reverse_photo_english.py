"""FIX-24 regression tests: tool-written reverse-photo guidance left in Greek.

The image result carries a ``reverse_photo`` block (steps + caveat) written
by the tool. ``translate_result`` did not translate it, so ``result_en`` (case
JSON, ZIP report.json) and ``result_i18n.en`` (history API) repeated the Greek
text. Result shapes below mirror the QA exports with synthetic values; stored
records are never rewritten. Greek search terms inside link URLs and values
copied from a source stay verbatim by design."""
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="osint-fix24-"))
os.environ.setdefault("AUTH_ENABLED", "true")
os.environ.setdefault("MONITORING_SCHEDULER", "false")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, i18n, main  # noqa: E402

GREEK = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")
STEPS = [
    "Ανέβασε την ίδια φωτογραφία (ή τοπικό crop περιοχής) σε κάθε μηχανή χειροκίνητα.",
    "Σύγκρινε ακριβείς/παρόμοιες εικόνες, πλαίσιο, φόντο, ρούχα, πινακίδες/σήματα — όχι πρόσωπο.",
    "Καταχώρησε πιθανό social URL/username ως υποψήφιο (possible), ποτέ ως ταυτοποίηση.",
    "Τρέξε pivot username/social έλεγχο και επιβεβαίωσε ανθρώπινα με ανεξάρτητα στοιχεία.",
]
CAVEAT = ("Καμία αναγνώριση προσώπου/ταυτοποίηση από την εφαρμογή· κάθε "
          "υποψήφιος είναι πιθανός μόνο και θέλει ανθρώπινη επιβεβαίωση.")
DORK = ("https://www.google.com/search?q=%22user%40example.com%22+"
        "(αγγελία+OR+πωλείται+OR+ενοικιάζεται)")
SOURCE_NAME = "Θωμάς Παράδειγμα"      # synthetic name copied from a source


def image_result(lang):
    return {
        "type": "image", "target": "a.png", "lang": lang,
        "summary": "PNG 8×8 · " + ("no GPS" if lang == "en" else "χωρίς GPS"),
        "sections": [{"title": "Image file" if lang == "en" else "Αρχείο εικόνας",
                      "items": [], "links": []}],
        "reverse_photo": {
            "engines": [{"name": "TinEye", "url": "https://tineye.com/"}],
            "steps": list(STEPS), "caveat": CAVEAT, "demo_ephemeral": False},
        "sources": [], "caveats": []}


def email_result(lang="en"):
    return {
        "type": "email", "target": "user@example.com", "lang": lang,
        "summary": "example.com · unknown", "sources": [], "caveats": [],
        "sections": [{"title": "Search links", "items": [
            {"label": "Profile name", "value":
             f"{SOURCE_NAME} · Kozani · followers 1 · since 2024-02-23"}],
            "links": [{"label": "Classified ads (manual)", "url": DORK}]}]}


RECORDS = (image_result("en"), image_result("el"), email_result("en"))


def leaves(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from leaves(v, f"{path}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from leaves(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


def tool_greek(obj):
    """Greek leaves that are neither a link URL nor source data."""
    return [(p, v) for p, v in leaves(obj)
            if GREEK.search(v) and not p.endswith("/url")
            and "Θωμάς" not in v]   # source data (masked spelling too)


class TranslationUnit(unittest.TestCase):
    def test_reverse_photo_guidance_is_translated(self):
        for lang in ("en", "el"):                      # stored in either
            shown = i18n.display_result(image_result(lang), "en")
            photo = shown["reverse_photo"]
            self.assertEqual(len(photo["steps"]), 4)
            self.assertEqual(photo["steps"][0].split()[0], "Upload")
            self.assertTrue(photo["caveat"].startswith("No face recognition"))
            self.assertEqual(tool_greek(shown), [], lang)
            self.assertEqual(photo["engines"],
                             [{"name": "TinEye", "url": "https://tineye.com/"}])

    def test_canonical_greek_and_input_are_untouched(self):
        original = image_result("en")
        before = json.dumps(original, ensure_ascii=False)
        i18n.display_result(original, "en")
        self.assertEqual(json.dumps(original, ensure_ascii=False), before)
        self.assertEqual(i18n.display_result(image_result("el"), "el")
                         ["reverse_photo"]["steps"], STEPS)

    def test_source_data_and_search_terms_stay_verbatim(self):
        shown = i18n.display_result(email_result(), "en")
        item = shown["sections"][0]["items"][0]["value"]
        self.assertTrue(item.startswith(SOURCE_NAME))
        self.assertEqual(shown["sections"][0]["links"][0]["url"], DORK)

    def test_unknown_reverse_photo_text_passes_through(self):
        result = image_result("en")
        result["reverse_photo"]["steps"].append("Κείμενο που δεν γνωρίζουμε")
        steps = i18n.display_result(result, "en")["reverse_photo"]["steps"]
        self.assertEqual(steps[-1], "Κείμενο που δεν γνωρίζουμε")


class ExportsAndApis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = mock.patch.dict(os.environ, {
            "DATA_DIR": tempfile.mkdtemp(prefix="osint-fix24-")})
        env.start()
        cls.addClassCleanup(env.stop)
        main._rate.clear()
        db.init_db()
        auth.create_user("f24admin", "f24admin-password-123", "admin")
        cls.client = TestClient(main.app)
        cls.client.__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)
        assert cls.client.post("/api/auth/login", json={
            "username": "f24admin",
            "password": "f24admin-password-123"}).status_code == 200
        cls.cid = cls.client.post(
            "/api/cases", json={"title": "fix24 case"}).json()["id"]
        with db.connect() as conn:
            for result in RECORDS:
                conn.execute(
                    "INSERT INTO investigations (case_id, target, type, "
                    "confidence, result_json, sources_json, sha256, created_by,"
                    " created_at, normalized_target) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (cls.cid, result["target"], result["type"],
                     "ανεπιβεβαίωτο", json.dumps(result, ensure_ascii=False),
                     "[]", db.canonical_hash(result), "f24admin", db.utcnow(),
                     result["target"]))
        cls.stored = cls.snapshot()

    @classmethod
    def snapshot(cls):
        with db.connect() as conn:
            return [tuple(x) for x in conn.execute(
                "SELECT result_json, sha256 FROM investigations ORDER BY id")]

    def get(self, url):
        main._rate.clear()
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, (url, r.text[:200]))
        return r

    def assert_english_photo(self, result_en, tag):
        self.assertEqual(tool_greek(result_en), [], tag)
        if result_en.get("reverse_photo"):
            self.assertTrue(result_en["reverse_photo"]["steps"][0]
                            .startswith("Upload the same photo"), tag)

    def test_case_json_report_and_zip_report(self):
        for level in ("standard", "partial", "strict"):
            doc = self.get(f"/api/cases/{self.cid}/report?format=json&lang=en"
                           f"&protection={level}").json()
            photos = [i for i in doc["investigations"]
                      if i["type"] == "image"]
            self.assertEqual(len(photos), 2)
            for inv in doc["investigations"]:
                self.assert_english_photo(inv["result_en"], level)
            for inv in photos:                       # canonical Greek kept
                self.assertEqual(inv["result"]["reverse_photo"]["steps"],
                                 STEPS)
        with zipfile.ZipFile(io.BytesIO(self.get(
                f"/api/cases/{self.cid}/export.zip?lang=en"
                "&protection=partial").content)) as z:
            report = json.loads(z.read("report.json"))
        for inv in report["investigations"]:
            self.assert_english_photo(inv["result_en"], "zip")

    def test_strict_zip_keeps_only_dossier_and_manifest(self):
        with zipfile.ZipFile(io.BytesIO(self.get(
                f"/api/cases/{self.cid}/export.zip?lang=en"
                "&protection=strict").content)) as z:
            self.assertEqual(sorted(z.namelist()),
                             ["dossier.html", "manifest.json"])
            self.assertFalse(GREEK.search(
                z.read("dossier.html").decode().split("<style")[0]))

    def test_history_api(self):
        for url in ("/api/investigations?lang=en",
                    f"/api/investigations?lang=en&case_id={self.cid}"):
            for inv in self.get(url).json():
                self.assert_english_photo(inv["result_i18n"]["en"], url)
        by_type = {i["id"]: i for i in self.get(
            "/api/investigations?lang=en").json()}
        email = next(i for i in by_type.values() if i["type"] == "email")
        shown = email["result_i18n"]["en"]["sections"][0]
        self.assertEqual(shown["links"][0]["url"], DORK)
        self.assertTrue(shown["items"][0]["value"].startswith(SOURCE_NAME))

    def test_greek_mode_and_stored_data_unchanged(self):
        el = self.get(f"/api/cases/{self.cid}/report?format=json&lang=el"
                      "&protection=standard").text
        self.assertNotIn("result_en", el)
        self.assertIn(STEPS[0], el)
        for inv in self.get("/api/investigations?lang=en").json():
            self.assertEqual(db.canonical_hash(inv["result"]), inv["sha256"])
        self.assertEqual(self.snapshot(), self.stored)


if __name__ == "__main__":
    unittest.main()

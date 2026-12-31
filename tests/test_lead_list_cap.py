"""A case with more leads than one list holds."""
import os
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("AUTH_ENABLED", "false")

from app import db, main  # noqa: E402


def leads(case_id: int, prefix: str, count: int) -> None:
    main.create_pivots(
        [{"type": "domain", "value": f"{prefix}{i}.example",
          "normalized": f"{prefix}{i}.example"} for i in range(count)],
        case_id, "admin")


class PendingLeadsAreNeverPushedOut(unittest.TestCase):
    def test_handled_leads_do_not_hide_pending_ones(self):
        db.init_db()
        with db.connect() as conn:
            case_id = conn.execute(
                "INSERT INTO cases (title, created_at, updated_at, created_by) "
                "VALUES ('cap', ?, ?, 'admin')",
                (db.utcnow(), db.utcnow())).lastrowid
        leads(case_id, "old", 50)
        leads(case_id, "done", 320)
        with db.connect() as conn:
            conn.execute("UPDATE pivots SET status='investigated' "
                         "WHERE case_id=? AND value LIKE 'done%'", (case_id,))
        listed = main.case_pivots(case_id)
        self.assertEqual(
            sum(p["status"] == "pending" for p in listed), 50)


if __name__ == "__main__":
    unittest.main()

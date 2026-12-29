"""v2.10.1 UI reorganisation: settings page, user action panel, accordion."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"


class UiReorgTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")
        cls.aside = cls.html.split("<aside>", 1)[1].split("</aside>", 1)[0]

    def test_settings_page_with_tabs(self):
        for marker in ('id="settingsbtn"', 'id="settingsview"',
                       'id="settingsback"', "data-settings-tab",
                       "data-settings-pane"):
            self.assertIn(marker, self.html)
        for tab in ("users", "modules", "monitoring", "retention",
                    "security", "system"):
            self.assertIn(f'data-settings-tab="{tab}"', self.html)
            self.assertIn(f'data-settings-pane="{tab}"', self.html)
        for marker in ("openSettings", "closeSettings", "renderSettingsTabs",
                       "#settings/"):
            self.assertIn(marker, self.js)

    def test_admin_controls_left_the_sidebar(self):
        for marker in ("admincard", "settingscard", "userlist", "modulelist",
                       "apikeybox", "monitoringbox", "retentionbox",
                       "createuser", "pwpolicy_save"):
            self.assertNotIn(marker, self.aside, marker)

    def test_sidebar_accordion_categories(self):
        for acc in ("cases", "search", "recent", "export"):
            self.assertIn(f'data-acc="{acc}"', self.aside)
            self.assertIn(f'data-acc-toggle="{acc}"', self.aside)
        self.assertIn("osint-sidebar-acc", self.js)
        self.assertIn("openAccordion", self.js)
        self.assertIn('id="cases-count"', self.html)
        self.assertIn('id="recent-count"', self.html)
        # sticky sidebar with its own scroll on desktop
        self.assertRegex(self.css, r"aside \{ position: sticky")
        self.assertIn(".card.acc.acc-open .acc-body", self.css)

    def test_single_user_action_panel(self):
        for marker in ('id="user_action_account"', 'id="user_action"',
                       'id="user_action_run"', 'id="user_action_extra"',
                       'id="user_search"', 'id="user_filter_role"',
                       'id="user_filter_status"', "create-user-box"):
            self.assertIn(marker, self.html)
        # no repeated per-user action buttons any more
        self.assertNotIn("data-uact", self.js)
        for marker in ("renderUsers", "updateUserActionPanel",
                       "runUserAction", "user_action_self_hint",
                       "user_action_last_admin_hint"):
            self.assertIn(marker, self.js)
        for action in ("reset", "disable", "enable", "revoke", "unlock",
                       "role", "expiry", "history", "delete"):
            self.assertIn(f'value="{action}"', self.html)

    def test_settings_i18n_parity(self):
        for key in ("settings_btn", "settings_page_title", "settings_back",
                    "settings_tab_users", "settings_tab_system",
                    "user_action_title", "user_action_run"):
            self.assertEqual(self.js.count(key + ":"), 2, key)

    def test_mobile_settings_and_touch_targets(self):
        self.assertIn(".settings-tabs { position: sticky; top: 0", self.css)
        self.assertIn("overflow-x: auto", self.css)
        self.assertRegex(self.css, r"\.settings-tabs button \{[^}]*min-height: 52px")
        self.assertRegex(self.css, r"\.acc-head \{[^}]*min-height: 52px")
        self.assertIn("overflow-x: clip", self.css)


if __name__ == "__main__":
    unittest.main()

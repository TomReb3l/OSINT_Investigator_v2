"""v2.31.15 username soft-200 false positives (kofas13) -> manual-only."""
import asyncio, unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from app import guide, lookups
from app.paths import VERSION
ROOT=Path(__file__).resolve().parent.parent
JS=(ROOT/"static/app.js").read_text(encoding="utf-8")
HTML=(ROOT/"static/index.html").read_text(encoding="utf-8")
MANUAL_ONLY=["Bluesky","Reddit","X (Twitter)","Instagram","TikTok","YouTube","Telegram","Twitch","Pinterest","Medium","Steam","Spotify","SoundCloud","Flickr","Gravatar","About.me"]
class Soft200ManualOnlyTests(unittest.TestCase):
    def test_counts_12_auto_34_manual_46_total(self):
        self.assertEqual(len(lookups.PLATFORMS),12)
        self.assertEqual(len(lookups.MANUAL_PROFILE_LINKS),34)
        self.assertTrue(all(r for _,_,r in lookups.PLATFORMS))
    def test_named_platforms_manual_with_links_not_auto(self):
        auto=[p[0] for p in lookups.PLATFORMS]
        manual={l.rsplit(" (χειροκίνητος",1)[0]:u for l,u in lookups.MANUAL_PROFILE_LINKS}
        for n in MANUAL_ONLY:
            self.assertNotIn(n,auto); self.assertIn(n,manual)
            self.assertIn("{u}",manual[n])
    def test_kofas13_no_possible_section_or_hits(self):
        async def fake(client,name,url,reliable):
            return {"label":name,"value":"Δεν βρέθηκε","status":"not-found","url":url}
        with patch("app.modules.allowed",return_value=True), patch.object(lookups,"_check_profile",side_effect=fake),\
             patch("app.deep.username_metadata_items",new=AsyncMock(return_value=[])),\
             patch("app.social.social_metadata_items",new=AsyncMock(return_value=([],[]))):
            r=asyncio.run(lookups.lookup_username("kofas13"))
        self.assertIn("0 βρέθηκαν",r["summary"]); self.assertIn("12 αυτόματοι",r["summary"])
        self.assertIn("34 χειροκίνητοι = 46",r["summary"])
        titles=[s["title"] for s in r["sections"]]
        self.assertFalse(any("Πιθανά" in t for t in titles))
        links=[l for s in r["sections"] for l in s.get("links",[])]
        for frag in ("bsky.app/profile/kofas13","tiktok.com/@kofas13","youtube.com/@kofas13","twitch.tv/kofas13","steamcommunity.com/id/kofas13","t.me/kofas13","x.com/kofas13"):
            self.assertTrue(any(frag in l["url"] for l in links),frag)
    def test_version_ui_guide(self):
        self.assertEqual(VERSION,"2.31.16")
        self.assertIn("12 αυτόματα + 34 χειροκίνητα",HTML)
        self.assertNotIn("  probable: [",JS)
        self.assertIn("v2.31.16",str(guide.guide_view("el")))
        self.assertIn("v2.31.16",str(guide.guide_view("en")))
if __name__=="__main__": unittest.main()

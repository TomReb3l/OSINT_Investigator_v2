"""v1.0.0 DEMO bug fixes."""
import asyncio, unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from app import lookups
from app.paths import VERSION
ROOT=Path(__file__).resolve().parent.parent
JS=(ROOT/'static/app.js').read_text(encoding='utf-8')
CSS=(ROOT/'static/styles.css').read_text(encoding='utf-8')
class Demo3117Tests(unittest.TestCase):
    def test_version_counts_classification(self):
        self.assertEqual(VERSION,'1.9.14')
        self.assertEqual(len(lookups.PLATFORMS),13)
        self.assertEqual(len(lookups.MANUAL_PROFILE_LINKS),33)
        self.assertIn('Roblox',[p[0] for p in lookups.PLATFORMS])
        self.assertFalse(any('Roblox' in p[0] for p in lookups.MANUAL_PROFILE_LINKS))
        self.assertIn('"Chess.com","Roblox"]',JS)
        self.assertNotIn('"Discord","Roblox"',JS)
        self.assertIn('13 αυτόματα + 33 χειροκίνητα',JS)
    def test_roblox_found_headline_next(self):
        async def fake_check(client,name,url,reliable):
            if name=='Roblox':
                return {'label':'Roblox','value':'Βρέθηκε · Demo · ID 1','status':'found','url':'https://www.roblox.com/users/1/profile'}
            return {'label':name,'value':'Δεν βρέθηκε','status':'not-found','url':url}
        # The extended catalogue queries real sites; a live hit there would
        # join the headline and make this test depend on the network.
        no_extended={'items':[],'links':[],'summary':'','status':None}
        with patch.object(lookups.modules,'allowed',return_value=True), \
             patch.object(lookups,'_check_profile',side_effect=fake_check), \
             patch.object(lookups.deep,'username_metadata_items',new=AsyncMock(return_value=[])), \
             patch.object(lookups.social,'social_metadata_items',new=AsyncMock(return_value=([],[]))), \
             patch.object(lookups.platforms,'extended_lookup',new=AsyncMock(return_value=no_extended)):
            r=asyncio.run(lookups.lookup_username('kofas13'))
        self.assertIn('1 βρέθηκε προφίλ: Roblox',r['summary'])
        self.assertIn('13 αυτόματοι',r['summary']); self.assertIn('33 χειροκίνητοι = 46',r['summary'])
        confirmed=[s for s in r['sections'] if s['title'].startswith('Επιβεβαιωμένα')][0]
        self.assertEqual([i['label'] for i in confirmed['items']],['Roblox'])
        manual=[s for s in r['sections'] if s['title'].startswith('Χειροκίνητοι')][0]
        self.assertFalse(any('Roblox' in l['label'] for l in manual['links']))
        steps=lookups._next_steps({**r,'type':'username'})
        self.assertIn('επιβεβαιωμένα προφίλ (Roblox)',steps[0]['label'])
    def test_next_steps_taxid_ip(self):
        invalid=lookups._next_steps({'type':'taxid','summary':'EL000000000 · μη έγκυρος στο VIES','sections':[],'entities':[]})
        self.assertIn('αντιγραφή',invalid[0]['label'])
        unknown=lookups._next_steps({'type':'taxid','summary':'EL1 · VIES άγνωστο (δεν απάντησε)','sections':[],'entities':[]})
        self.assertIn('χειροκίνητα στο VIES',unknown[0]['label'])
        ip=lookups._next_steps({'type':'ip','summary':'192.0.2.1 · τεκμηρίωσης TEST-NET-1','sections':[],'entities':[]})
        self.assertIn('ειδική IP',ip[0]['label'])
    def test_ui_fixes(self):
        for tok in ['async function runImageAnalysis()','return runImageAnalysis();',
                    'runBtn.setAttribute("aria-disabled", runBtn.disabled ? "true" : "false")',
                    'hasTools: tools.length > 0','flow.hasTools) ? "4. " : "3. "',
                    'c.id !== activeSearchCard && !opts.keepResult',
                    'changedView && !opts.keepResults','settings_back_${returnView}',
                    'keepResults: true']:
            self.assertIn(tok,JS)
        self.assertNotIn('showToast(t("rphoto_sample_ready"))',JS)
        self.assertIn('pointer-events: none',CSS)
        self.assertIn('top: calc(76px',CSS)
if __name__=='__main__': unittest.main()

import os, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
class CiFixTests(unittest.TestCase):
    def test_make_icons_keeps_derivatives_under_budget(self):
        subprocess.run([sys.executable,'tools/make_icons.py'],cwd=ROOT,check=True,capture_output=True,text=True)
        for p in (ROOT/'static').glob('*.png'):
            self.assertLess(p.stat().st_size,150_000,p.name)
    def test_clear_cli_greek_on_cp1252(self):
        env=dict(os.environ,PYTHONIOENCODING='cp1252',OSINT_DATA_DIR=tempfile.mkdtemp())
        out=subprocess.run([sys.executable,'clear_investigations.py','--dry-run'],cwd=ROOT,env=env,capture_output=True,text=True,encoding='utf-8')
        self.assertEqual(out.returncode,0,out.stderr)
        self.assertIn('τίποτα δεν διαγράφηκε',out.stdout)
if __name__=='__main__': unittest.main()

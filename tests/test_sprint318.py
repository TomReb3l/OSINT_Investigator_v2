import ast, os, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
class CiFixTests(unittest.TestCase):
    def test_make_icons_keeps_derivatives_under_budget(self):
        subprocess.run([sys.executable,'tools/make_icons.py'],cwd=ROOT,check=True,capture_output=True,text=True,encoding='utf-8',errors='replace')
        for p in (ROOT/'static').glob('*.png'):
            self.assertLess(p.stat().st_size,150_000,p.name)
    def test_clear_cli_greek_on_cp1252(self):
        env=dict(os.environ,PYTHONIOENCODING='cp1252',OSINT_DATA_DIR=tempfile.mkdtemp())
        out=subprocess.run([sys.executable,'clear_investigations.py','--dry-run'],cwd=ROOT,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace')
        self.assertEqual(out.returncode,0,out.stderr)
        self.assertIn('τίποτα δεν διαγράφηκε',out.stdout)
    def test_all_text_subprocesses_decode_utf8(self):
        # Windows locale decoding (cp1252) must never be used for child
        # output: Greek UTF-8 bytes otherwise crash the reader thread and
        # leave stdout=None. Audit every subprocess.run(text=True) call.
        offenders=[]
        for path in ROOT.rglob('*.py'):
            if {'__pycache__','.venv','venv','site-packages','dist','build'} & set(path.parts): continue
            tree=ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if not isinstance(node,ast.Call): continue
                if not (isinstance(node.func,ast.Attribute) and node.func.attr=='run' and isinstance(node.func.value,ast.Name) and node.func.value.id=='subprocess'): continue
                kw={k.arg:k.value for k in node.keywords if k.arg}
                if isinstance(kw.get('text'),ast.Constant) and kw['text'].value is True:
                    enc=kw.get('encoding')
                    if not (isinstance(enc,ast.Constant) and enc.value=='utf-8'):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders,[])
if __name__=='__main__': unittest.main()

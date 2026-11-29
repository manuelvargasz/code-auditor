"""Pruebas básicas: python -m unittest discover -s tests -v"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from code_auditor import audit  # noqa: E402
from app import safe_rel  # noqa: E402

DEMO = ROOT / "examples" / "proyecto_demo"


def run_on(code: str, name="t.py"):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / name).write_text(code, encoding="utf-8")
        return audit(Path(tmp))


def rules(result, category=None):
    return {f.rule.split("-")[0] for f in result["findings"] if category in (None, f.category)}


class TestErrors(unittest.TestCase):
    def test_syntax_error(self):
        self.assertIn("E000", rules(run_on("def f(:\n  pass\n")))

    def test_mutable_default(self):
        self.assertIn("E004", rules(run_on("def f(x=[]):\n    return x\n")))

    def test_division_by_zero(self):
        self.assertIn("E005", rules(run_on("y = 1 / 0\n")))

    def test_undefined_name(self):
        self.assertIn("E001", rules(run_on("print(nombre_inexistente)\n")))

    def test_infinite_loop(self):
        self.assertIn("E013", rules(run_on("while True:\n    pass\n")))

    def test_clean_code_has_no_errors(self):
        code = "def suma(a, b):\n    return a + b\n\nprint(suma(1, 2))\n"
        self.assertEqual(rules(run_on(code), "ERROR"), set())


class TestPractices(unittest.TestCase):
    def test_bare_except(self):
        self.assertIn("P012", rules(run_on("try:\n    x = 1\nexcept:\n    pass\n")))

    def test_hardcoded_secret(self):
        self.assertIn("P025", rules(run_on('password = "super-secreta"\n')))

    def test_eval(self):
        self.assertIn("P015", rules(run_on('x = eval("1+1")\n')))


class TestAIDetection(unittest.TestCase):
    def test_ai_like_scores_higher_than_human_like(self):
        r = audit(DEMO)
        ia = r["ai_files"]["servicio_ia.py"]["score"]
        humano = r["ai_files"]["tienda_humano.py"]["score"]
        self.assertGreaterEqual(ia, 55)
        self.assertLess(humano, 30)


class TestSecurity(unittest.TestCase):
    def test_path_traversal_blocked(self):
        self.assertEqual(safe_rel("../../x.py"), Path("x.py"))
        self.assertIsNone(safe_rel("venv/lib/x.py"))
        self.assertIsNone(safe_rel("readme.txt"))


if __name__ == "__main__":
    unittest.main()

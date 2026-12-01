import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bench", ROOT / "scripts" / "benchmark.py")
assert spec and spec.loader
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)
LABS = [ROOT / "labs" / "xmgoat" / "scenarios", ROOT / "labs" / "unseen" / "aks-openai-terraform"]


@pytest.mark.skipif(not all(p.exists() for p in LABS), reason="labs submodules not checked out")
def test_benchmark_table(capsys: pytest.CaptureFixture[str]) -> None:
    bench.main()
    out = capsys.readouterr().out
    assert out.startswith("| Measure | Count | Rate |")
    assert "| XMGoat, expected chains found | 6/6 | 100 % |" in out

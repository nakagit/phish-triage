# -*- coding: utf-8 -*-
"""
tests/test_cleanup.py

検体の世代管理を確認する。一時フォルダだけを使い、実際の検体には触れない。

    python3 tests/test_cleanup.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CLEANUP = Path(__file__).resolve().parent.parent / "cleanup.py"
SUFFIXES = (".report.eml", ".original.eml", ".result.json", ".insight.json")
no = 0


def check(label: str, ok: bool) -> None:
    global no
    no += 1
    print(f"{'OK' if ok else 'NG'} {no} {label}")
    if not ok:
        sys.exit(1)


def add(spool: Path, job: str, days: int, result: str | None) -> None:
    for suffix in SUFFIXES:
        if suffix == ".result.json" and result is None:
            continue
        f = spool / f"{job}{suffix}"
        f.write_text(result if suffix == ".result.json" else "x", encoding="utf-8")
        old = time.time() - days * 86400
        os.utime(f, (old, old))


def jobs(spool: Path) -> set[str]:
    return {p.name.split(".")[0] for p in spool.iterdir()}


with tempfile.TemporaryDirectory() as tmp:
    spool = Path(tmp) / "custom-spool"
    spool.mkdir()
    conf = Path(tmp) / "config.yaml"
    conf.write_text(f"spool:\n  path: {spool}\n", encoding="utf-8")

    # 環境変数の影響を受けないようにし、config.yaml だけで場所を伝える
    env = {k: v for k, v in os.environ.items() if not k.startswith("PHISH_")}
    env["PHISH_CONFIG"] = str(conf)

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(CLEANUP), *args],
                              env=env, capture_output=True, text=True)

    v = lambda name: json.dumps({"verdict": name})
    add(spool, "benign-old", 31, v("benign"))
    add(spool, "benign-new", 29, v("benign"))
    add(spool, "unknown-old", 181, v("unknown"))
    add(spool, "malicious-mid", 200, v("malicious"))
    add(spool, "malicious-old", 366, v("malicious"))
    add(spool, "no-result", 1000, None)
    add(spool, "broken", 1000, "{壊れた JSON")
    add(spool, "strange", 1000, v("想定外"))
    add(spool, "not-text", 1000, '{"verdict": ["benign"]}')
    (spool / "enrich-cache.db").write_text("x")
    before = jobs(spool)

    r = run("--dry-run")
    check("--dry-run では何も消えない", r.returncode == 0 and jobs(spool) == before)
    check("--dry-run で対象が表示される", "削除対象 3 件" in r.stderr)

    r = run()
    left = jobs(spool)
    check("config.yaml の保存先が使われる", r.returncode == 0 and left != before)
    check("期限を過ぎた検体は関連ファイルごと消える",
          not left & {"benign-old", "unknown-old", "malicious-old"})
    check("期限内の検体は残る", {"benign-new", "malicious-mid"} <= left)
    check("解析結果がない検体は何日経っても残る", "no-result" in left)
    check("結果が壊れている、または判定が不明な検体も残る",
          {"broken", "strange", "not-text"} <= left)
    check("残した検体が警告に出る", "4 件" in r.stderr and "no-result" in r.stderr)
    check("検体以外のファイルに触れない", (spool / "enrich-cache.db").exists())

print("すべて OK")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
/opt/phish/cleanup.py

スプール内の検体を判定に応じて世代管理する。

方針:
  - 悪性・疑わしい: 長期保管。インシデントの証跡として価値がある
  - 判定不能: 中期。後から手動解析する可能性がある
  - 問題なし: 短期。保管する意味が薄く、容量を圧迫するだけ
  - result.json がない・読めない・判定が不明: 削除しない。
    解析が失敗した可能性があり、人が確認するまで残す

削除は .report.eml / .original.eml / .result.json / .insight.json を
セットで行う。

使い方:
  cleanup.py --dry-run    削除せず、対象だけを表示する
  cleanup.py              実際に削除する
"""
import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "analyzer"))

from config import cfg

# 保存先は解析API と同じ config.yaml の spool.path を使う。
# 別々に指定すると、場所を変えたときに片方だけ古い場所を見続ける。
# PHISH_SPOOL は一時的な上書き用
SPOOL = Path(os.environ.get("PHISH_SPOOL") or cfg.get("spool.path"))

# 判定ごとの保持日数。
# 証跡の保持期間は法務・監査の要件によるため、必要なら調整すること
RETENTION_DAYS = {
    "malicious": 365,
    "suspicious": 365,
    "unknown": 180,
    "benign": 30,
}

log = logging.getLogger("phish-cleanup")


def verdict_of(job_id: str) -> str | None:
    """result.json から判定を読む。無ければ None"""
    path = SPOOL / f"{job_id}.result.json"
    if not path.exists():
        return None
    try:
        verdict = json.loads(path.read_text(encoding="utf-8")).get("verdict")
        return verdict if isinstance(verdict, str) else None
    except Exception as e:
        log.warning("result.json を読めません %s: %s", job_id, e)
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="保持期間を過ぎた検体を削除する")
    ap.add_argument("--dry-run", action="store_true",
                    help="削除せず、対象だけを表示する")
    dry_run = ap.parse_args().dry_run

    if not SPOOL.is_dir():
        log.error("スプールがありません: %s", SPOOL)
        return 1

    now = time.time()
    deleted = 0
    failed = 0
    unresolved: list[str] = []
    kept: dict[str, int] = {}
    freed = 0

    # .report.eml を基準にジョブを列挙する
    for report in sorted(SPOOL.glob("*.report.eml")):
        job_id = report.name[: -len(".report.eml")]

        verdict = verdict_of(job_id)
        days = RETENTION_DAYS.get(verdict)
        if days is None:
            # 判定が分からないものは、何日経っても自動では消さない
            unresolved.append(job_id)
            continue

        age_days = (now - report.stat().st_mtime) / 86400

        if age_days < days:
            kept[verdict] = kept.get(verdict, 0) + 1
            continue

        if dry_run:
            log.info("削除対象: %s (%s, %.0f日経過)", job_id, verdict, age_days)
            deleted += 1
            continue

        # 関連ファイルをまとめて削除する。
        # .report.eml は一覧の基準なので最後に消す。
        # 先に消すと、途中で失敗したときに残りが二度と見つからなくなる
        try:
            for suffix in (".insight.json", ".original.eml",
                           ".result.json", ".report.eml"):
                target = SPOOL / f"{job_id}{suffix}"
                if target.exists():
                    size = target.stat().st_size
                    target.unlink()
                    freed += size
        except OSError as e:
            log.error("削除に失敗 %s: %s", job_id, e)
            failed += 1
            continue

        log.info("削除: %s (%s, %.0f日経過)", job_id, verdict, age_days)
        deleted += 1

    summary = ", ".join(f"{k}:{v}" for k, v in sorted(kept.items()))
    if dry_run:
        log.info("確認のみ。削除対象 %d 件 / 保持 %s", deleted, summary or "なし")
    else:
        log.info("完了。削除 %d 件 / %.1f MB 解放 / 保持 %s",
                 deleted, freed / 1024 / 1024, summary or "なし")
    if unresolved:
        # 解析中のものも一時的に含まれる
        log.warning("判定が分からない検体が %d 件あります。"
                    "自動では削除しないため、確認してください: %s%s",
                    len(unresolved), ", ".join(unresolved[:10]),
                    " ほか" if len(unresolved) > 10 else "")
    return 1 if failed else 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    sys.exit(main())

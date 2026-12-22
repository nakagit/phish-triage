# -*- coding: utf-8 -*-
"""
tests/test_inline.py

通常転送のとき、報告者本人のヘッダーで判定していないかを確認する。
検体も LLM も不要。

    python3 tests/test_inline.py
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, os.environ.get(
    "PHISH_ANALYZER_DIR",
    str(Path(__file__).resolve().parent.parent / "analyzer"),
))

import detector_attach as da
import detector_header as dh
import detector_url as du
import reporter
from parser import parse_report
from scoring import Scorer

scorer = Scorer()
# 設定された自組織ドメインの社員が、通常転送で報告した想定
STAFF = f"staff@{scorer.org_domains[0]}"
failed = 0


def check(name, ok):
    """1項目の結果を表示し、失敗を数える"""
    global failed
    failed += not ok
    print(f"{'OK' if ok else 'NG'} {name}")


def analyze(body):
    """通常転送の報告メールを組み立てて解析する"""
    raw = (f"From: {STAFF}\r\nReply-To: private@other.example\r\n"
           "Message-ID: <report@staff.example>\r\nSubject: Fwd: test\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n\r\n"
           f"{body}\r\n").encode()
    rep = parse_report(raw)
    url = du.detect(rep, scorer.org_domains)
    att = da.detect(rep)
    signals = dh.detect(rep, scorer.org_domains) + url.signals + att.signals
    result = scorer.score(signals, mode=rep.mode)
    return result, {s.rule_id for s in signals}, reporter.build(
        rep, result, url, att, [])


result, ids, out = analyze("明日のランチは12時です。")
check("1 普通の文面でシグナルが立たない", not ids)
check("2 「疑わしい」にも「問題なし」にもしない", result.verdict == "unknown")
check("3 報告者を IOC に含めない",
      not (out.iocs["sender_address"] or out.iocs["message_id"]))
check("4 報告者を元の差出人として表示しない", "staff@" not in out.body_user + out.body_soc.split("■ 元メール")[1])

_, ids, _ = analyze("https://www.other-site.com/")
check("5 外部リンクだけで U08 が立たない", "U08" not in ids)

_, ids, _ = analyze("https://bit.ly/test")
check("6 URL の検出は引き続き働く", "U06" in ids)

sys.exit(1 if failed else 0)

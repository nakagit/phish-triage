# -*- coding: utf-8 -*-
"""
tests/test_gui.py

画面の動作と安全性を確認する。
一時フォルダと擬似 LLM を使うので、実際の検体や LM Studio には触れない。

    python3 tests/test_gui.py
"""
import json
import os
import re
import sys
import tempfile
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ANALYZER = os.environ.get(
    "PHISH_ANALYZER_DIR", str(Path(__file__).resolve().parent.parent / "analyzer"))
sys.path.insert(0, ANALYZER)

EVIL = "<script>alert(1)</script>"
# 考察の応答。テストごとに差し替える
ai_reply = {"text": ""}


class FakeLlm(BaseHTTPRequestHandler):
    """LM Studio の代わりに決まった応答を返す"""

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        prompt = json.loads(body)["messages"][0]["content"]
        text = ai_reply["text"] if "考察" in prompt else '{"signals": ["C02"]}'
        data = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": text}}]})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data.encode())

    def log_message(self, *args):
        pass


fake = HTTPServer(("127.0.0.1", 0), FakeLlm)
threading.Thread(target=fake.serve_forever, daemon=True).start()

# 設定ファイルより環境変数が優先されるので、本番の設定には影響しない
spool = Path(tempfile.mkdtemp(prefix="phish-gui-test-"))
os.environ.update({
    "PHISH_SPOOL_PATH": str(spool),
    "PHISH_LLM_ENABLED": "true",
    "PHISH_LLM_API": "openai",
    "PHISH_LLM_URL": f"http://127.0.0.1:{fake.server_port}",
    "PHISH_NOTIFY_SHADOW_MODE": "true",
    "PHISH_GUI_ENABLED": "true",
    "PHISH_GUI_ALLOWED_HOSTS": "127.0.0.1,localhost",
    # 本番の脅威インテリには照会しない（到達できない宛先にする）
    "PHISH_OPENCTI_URL": "http://127.0.0.1:9",
})

import requests  # noqa: E402
import uvicorn  # noqa: E402

import api  # noqa: E402

server = uvicorn.Server(uvicorn.Config(api.app, host="127.0.0.1", port=0, log_level="error"))
threading.Thread(target=server.run, daemon=True).start()
while not server.started:
    time.sleep(0.05)
BASE = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"

failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print(f"{'OK' if ok else 'NG'} {name}")


def upload(raw, kind="original", **kw):
    return requests.post(f"{BASE}/gui/upload?kind={kind}", data=raw, timeout=20, **kw)


def wait(job_id):
    for _ in range(200):
        if requests.get(f"{BASE}/gui/jobs/{job_id}/status", timeout=5).json()["done"]:
            return requests.get(f"{BASE}/results/{job_id}", timeout=5).json()
        time.sleep(0.1)
    raise SystemExit("解析が終わりません")


# 件名、差出人名、添付名、URL に攻撃コードを入れたメール
mail = EmailMessage()
mail["From"] = '"evil" <x@bad-sender.com>'
mail["Reply-To"] = f'"{EVIL}" <y@other-reply.com>'
mail["Subject"] = f"件名{EVIL}"
mail["Authentication-Results"] = "mx.google.com; spf=fail; dmarc=fail header.from=bad-sender.com"
mail.set_content('パスワードを入力 http://bad-link.com/"onmouseover="alert(1)')
mail.add_attachment(b"x", maintype="application", subtype="octet-stream",
                    filename="<img src=x onerror=alert(1)>.pdf.exe")
RAW = mail.as_bytes()

r = upload(RAW)
job = r.json().get("job_id", "")
result = wait(job)
check("1 保存した元のメールを、ヘッダーつきで解析する",
      result["mode"] == "attached" and result["verdict"] == "malicious")
check("2 元のメールを変えずに保存する",
      RAW.strip() in (spool / f"{job}.report.eml").read_bytes())

fwd = upload(RAW, kind="forwarded").json()["job_id"]
check("3 転送メールは包まずに解析する", wait(fwd)["mode"] == "inline")
check("4 メール以外のファイルを断る", upload(b"\x89PNG\r\n\x1a\n").status_code == 400)

ai_reply["text"] = json.dumps({
    "summary": f"要約{EVIL}", "technique": "手口 http://ai-link.com/x",
    "evidence": ["根拠"], "doubts": "文字列", "checks": [1, "確認"]})
before = (spool / f"{job}.result.json").read_bytes()
r = requests.post(f"{BASE}/gui/jobs/{job}/insight", timeout=20)
check("5 AI 考察を作成できる", r.status_code == 200)
check("6 AI 考察が判定を変えない", before == (spool / f"{job}.result.json").read_bytes())

ai_reply["text"] = "作れませんでした"
r = requests.post(f"{BASE}/gui/jobs/{fwd}/insight", timeout=20)
check("7 読めない AI 応答は失敗として扱う",
      r.status_code == 502 and not (spool / f"{fwd}.insight.json").exists())

pages = {n: requests.get(BASE + p, timeout=10) for n, p in {
    "履歴": "/gui/", "詳細": f"/gui/jobs/{job}", "レポート": f"/gui/jobs/{job}/report",
    "履歴レポート": "/gui/history-report", "検索": f"/gui/?q={EVIL}&verdict={EVIL}",
}.items()}
for i, (name, r) in enumerate(pages.items(), 8):
    # タグとして解釈される形で残っていないこと
    bad = EVIL in r.text or "<img" in r.text or re.search(r"<[^>]*\sonmouseover=", r.text)
    check(f"{i} 攻撃コードが動かない: {name}", r.status_code == 200 and not bad)

rep = pages["レポート"]
check("13 レポートに考察と3つの対策が入る",
      all(t in rep.text for t in ("要約", "回避策", "緩和策", "改善策")))
check("14 レポートに外部参照、スクリプト、リンクがない",
      not re.search(r"<script|<link|<a |<[^>]*\ssrc=|url\(", rep.text)
      and "http://" not in re.sub(r'xmlns="[^"]*"', "", rep.text))
check("15 レポートがファイルとして保存される",
      "attachment" in rep.headers["Content-Disposition"])
check("16 履歴レポートに件数と考察の要約が入る",
      "2 件" in pages["履歴レポート"].text and "AI: 要約" in pages["履歴レポート"].text)

n = len(list(spool.glob("*.report.eml")))
evil_origin = {"Origin": "https://evil.example"}
blocked = [upload(RAW, headers=evil_origin).status_code,
           upload(RAW, headers={"Origin": "null"}).status_code,
           requests.post(f"{BASE}/ingest/mail", data=RAW, headers=evil_origin, timeout=5).status_code]
check("17 別サイトからの登録を断る",
      blocked == [403] * 3 and n == len(list(spool.glob("*.report.eml"))))
check("18 知らないホスト名でのアクセスを断る",
      requests.get(f"{BASE}/gui/", headers={"Host": "evil.example"}, timeout=5).status_code == 400)
check("19 不正な受付番号を断る",
      all(requests.get(f"{BASE}/gui/jobs/{x}", timeout=5).status_code == 404
          for x in ("..%2f..%2fetc%2fpasswd", "20260101-000000-zzzzzzzz")))
check("20 これまでの API も使える",
      requests.post(f"{BASE}/ingest/mail", data=RAW, timeout=10).status_code == 202)

time.sleep(1)
server.should_exit = True
print("すべて OK" if not failed else f"NG: {failed} 件")
sys.exit(1 if failed else 0)

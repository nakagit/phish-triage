# -*- coding: utf-8 -*-
"""
tests/test_pull.py

pull.py と受信サーバー側のゲートスクリプトを、つなげて確認する。
ssh を偽物に差し替えるので、実際のサーバーには接続しない。

    python3 tests/test_pull.py
"""
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "deploy" / "receiver" / "phish-gate"
no = 0
received: list[bytes] = []
api_status = {"code": 202}


def check(label: str, ok: bool) -> None:
    global no
    no += 1
    print(f"{'OK' if ok else 'NG'} {no} {label}")
    if not ok:
        sys.exit(1)


class FakeApi(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if api_status["code"] == 202:
            received.append(body)
        self.send_response(api_status["code"])
        self.end_headers()
        self.wfile.write(b'{"job_id": "test"}')

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "phish"
    new, cur = home / "Maildir" / "new", home / "Maildir" / "cur"
    new.mkdir(parents=True)
    secret = Path(tmp) / "secret"
    secret.write_text("secret")

    def gate(command: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(GATE)], capture_output=True, env={
            "HOME": str(home), "PATH": os.environ["PATH"],
            "SSH_ORIGINAL_COMMAND": command})

    # ---- ゲートスクリプト単体 ----
    mail = b"From: a@example.com\r\n\r\n\x00\xff body without newline"
    name = "1766400000.V801I1234M567.mail.example.com"
    (new / name).write_bytes(mail)
    (new / "link").symlink_to(secret)

    r = gate("list")
    check("一覧に未処理メールだけが出る", r.stdout.decode().split() == [name])
    check("内容が1バイトも変わらない", gate(f"fetch {name}").stdout == mail)

    marker = Path(tmp) / "pwned"
    bad = ["", "id", "list; id", "list ", "LIST", "fetch", "fetch ", "rm " + name,
           "fetch ../../secret", "fetch /etc/passwd", "fetch link", "fetch .",
           "fetch -n", f"fetch {name} x", f"fetch {name}\nid", f"list\n{name}",
           f"fetch $(touch {marker})", f"ack {name};touch {marker}",
           f"fetch `touch {marker}`", "ack ../new/" + name, "fetch *"]
    results = [gate(c) for c in bad]
    check("許可していない要求をすべて断る",
          all(r.returncode != 0 and r.stdout == b"" for r in results))
    check("埋め込まれたコマンドが動かない",
          not marker.exists() and (new / name).exists())

    old = cur / "old:2,S"
    cur.mkdir()
    old.write_text("x")
    os.utime(old, (time.time() - 30 * 86400,) * 2)
    r = gate(f"ack {name}")
    check("ack で処理済みに移る", r.returncode == 0 and not (new / name).exists()
          and (cur / f"{name}:2,S").read_bytes() == mail)
    check("古い処理済みメールが消える", not old.exists())
    (new / name).write_bytes(b"other")
    check("処理済みメールを上書きしない", gate(f"ack {name}").returncode != 0
          and (cur / f"{name}:2,S").read_bytes() == mail and (new / name).exists())
    (new / name).unlink()
    (new / "link").unlink()

    # ---- pull.py とつなげて確認 ----
    server = HTTPServer(("127.0.0.1", 0), FakeApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    # 最後の引数を SSH_ORIGINAL_COMMAND に渡すだけの偽の ssh
    bindir = Path(tmp) / "bin"
    bindir.mkdir()
    ssh = bindir / "ssh"
    ssh.write_text(f'#!/bin/bash\nHOME="{home}" SSH_ORIGINAL_COMMAND="${{@: -1}}" '
                   f'exec "{GATE}"\n')
    ssh.chmod(0o755)

    conf = Path(tmp) / "config.yaml"
    conf.write_text("pull:\n  ssh_target: phish@test\n  ssh_key: /dev/null\n"
                    f"  api_url: http://127.0.0.1:{server.server_port}/ingest/mail\n")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PHISH_") and "proxy" not in k.lower()}
    env.update(PHISH_CONFIG=str(conf), PATH=f"{bindir}:{os.environ['PATH']}")

    def pull() -> int:
        return subprocess.run([sys.executable, str(REPO / "pull.py")],
                              env=env, capture_output=True).returncode

    check("未処理メールがなければ正常に終わる", pull() == 0 and not received)

    mails = {f"17664000{i:02}.M{i}.host": f"mail {i}".encode() for i in range(3)}
    for k, b in mails.items():
        (new / k).write_bytes(b)

    api_status["code"] = 500
    check("API が失敗したら、メールを未処理のまま残す",
          pull() == 1 and {p.name for p in new.iterdir()} == set(mails))

    api_status["code"] = 202
    check("API が直れば、次の回で全件取り込む",
          pull() == 0 and received == list(mails.values()) and not list(new.iterdir()))
    check("もう一度動かしても二重に取り込まない", pull() == 0 and len(received) == 3)

print("すべて OK")

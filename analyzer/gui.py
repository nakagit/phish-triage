# -*- coding: utf-8 -*-
"""
analyzer/gui.py

ブラウザ用の画面。履歴の表示、メールの登録、AI 考察、HTML レポートの出力を行う。

安全上の原則:
  - 表示する内容（件名、差出人、URL、AI の文章）はすべて攻撃者が書ける。
    Jinja2 の自動エスケープを必ず有効にし、|safe はメールの内容に使わない。
  - Content-Security-Policy で、埋め込まれたスクリプトの実行と外部通信を禁じる。
  - 不審な URL はリンクにせず、無害化した文字として表示する。
  - ログイン機能がないため、127.0.0.1 だけで待ち受ける前提。
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastapi import BackgroundTasks, FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup
from starlette.middleware.trustedhost import TrustedHostMiddleware

import insight
import llm
import measures
from config import cfg
from reporter import CATEGORY_JA, defang, defang_domain
from scoring import VERDICT_JA

log = logging.getLogger("phish-gui")

HERE = Path(__file__).resolve().parent
JST = timezone(timedelta(hours=9))

MAX_UPLOAD = 30 * 1024 * 1024   # 登録できるメールの上限（30MB）
PAGE_SIZE = 50                  # 履歴1ページの件数
MAX_REPORT_ROWS = 1000          # 履歴レポートに載せる上限

# job_id はこの形だけを受け付ける。ファイル名に使うため厳密に検査する
_JOB_RE = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")

# 画面用。スクリプトと CSS は自分のファイルだけを許可する
_CSP_PAGE = ("default-src 'none'; script-src 'self'; style-src 'self'; "
             "connect-src 'self'; img-src 'self'; form-action 'self'; "
             "base-uri 'none'; frame-ancestors 'none'")
# 保存用レポート。スクリプトも通信も一切許可しない
_CSP_REPORT = ("default-src 'none'; style-src 'unsafe-inline'; "
               "base-uri 'none'; form-action 'none'")

# AI 考察は1件ずつ作る。同時に頼むと LLM の応答が遅くなるため
_insight_lock = threading.Lock()


# ----------------------------------------------------------------------
# ブラウザ経由の不正なアクセスを防ぐ
# ----------------------------------------------------------------------

def protect(app: FastAPI) -> None:
    """API を含む全体に適用する"""

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # 他のサイトを開いただけで、裏からメールを登録されるのを防ぐ。
        # curl や pull.py は Origin を送らないので影響しない
        origin = request.headers.get("origin")
        if (request.method not in ("GET", "HEAD") and origin is not None
                and urlsplit(origin).netloc != request.headers.get("host")):
            return JSONResponse({"error": "別のサイトからの操作は受け付けません"}, 403)

        response = await call_next(request)
        if request.url.path.startswith("/gui"):
            response.headers.setdefault("Content-Security-Policy", _CSP_PAGE)
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # DNS リバインディング対策。許可したホスト名以外は 400 で断る
    hosts = [h.strip() for h in str(cfg.get("gui.allowed_hosts")).split(",") if h.strip()]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts, www_redirect=False)


# ----------------------------------------------------------------------
# メールの下ごしらえ
# ----------------------------------------------------------------------

def _has_attached_mail(raw: bytes) -> bool:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return any(p.get_content_type() == "message/rfc822" for p in msg.walk())


def wrap_original(raw: bytes) -> bytes:
    """
    直接保存した元のメールを「添付ファイルとして転送」と同じ形に包む。
    元のメールは1バイトも変えない
    """
    mark = "wrap-" + uuid.uuid4().hex
    head = (
        "From: gui-upload@localhost\r\n"
        "To: report@localhost\r\n"
        "Subject: uploaded from GUI\r\n"
        "MIME-Version: 1.0\r\n"
        f'Content-Type: multipart/mixed; boundary="{mark}"\r\n\r\n'
        f"--{mark}\r\n"
        "Content-Type: message/rfc822\r\n"
        "Content-Disposition: attachment\r\n\r\n"
    ).encode()
    return head + raw + f"\r\n--{mark}--\r\n".encode()


# ----------------------------------------------------------------------
# 登録
# ----------------------------------------------------------------------

def register(app: FastAPI, spool: Path, scorer, accept_mail) -> None:
    """画面を app に追加する"""
    env = Environment(loader=FileSystemLoader(HERE / "templates"),
                      autoescape=True, trim_blocks=True, lstrip_blocks=True)
    env.filters["defang"] = lambda v: defang(str(v or ""))
    env.filters["defang_domain"] = lambda v: defang_domain(str(v or ""))
    env.filters["when"] = lambda v: str(v or "")[:16].replace("T", " ")
    env.globals.update(verdict_ja=VERDICT_JA, category_ja=CATEGORY_JA,
                       measure_categories=measures.CATEGORIES,
                       llm_enabled=llm.ENABLED)

    # ---- 読み込み ----

    def read_json(path: Path) -> dict | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            log.warning("読み込めません %s: %s", path.name, e)
            return None

    def load(job_id: str) -> dict | None:
        """1件分を画面用に整える。検体自体がなければ None"""
        has_mail = (spool / f"{job_id}.report.eml").exists()
        data = read_json(spool / f"{job_id}.result.json")
        if data is None:
            if not has_mail:
                return None
            data = {"pending": True}

        # job_id の先頭は受付日時なので、再解析しても変わらない
        data["job_id"] = job_id
        data["received"] = (f"{job_id[:4]}-{job_id[4:6]}-{job_id[6:8]} "
                            f"{job_id[9:11]}:{job_id[11:13]}")
        data["signals"] = data.get("signals") or []
        data["iocs"] = data.get("iocs") or {}
        if data.get("verdict") not in VERDICT_JA:
            data["verdict"] = "unknown"
        data["score_text"] = ("即時確定" if data.get("instant")
                              else f"{data['score']}点" if data.get("score") is not None
                              else "点数なし")

        ai = read_json(spool / f"{job_id}.insight.json")
        if ai:
            ai["stale"] = ai.get("for_analysis") != data.get("analyzed_at")
        data["insight"] = ai
        return data

    def search(q: str, verdict: str, since: str, until: str) -> list[dict]:
        """条件に合う履歴を新しい順で返す"""
        ids = {p.name[:-len(".report.eml")] for p in spool.glob("*.report.eml")}
        rows = []
        for job_id in sorted(ids, reverse=True):
            if not _JOB_RE.fullmatch(job_id):
                continue
            day = f"{job_id[:4]}-{job_id[4:6]}-{job_id[6:8]}"
            if (since and day < since) or (until and day > until):
                continue
            job = load(job_id)
            if job is None:
                continue
            if verdict and (job.get("pending") or job["verdict"] != verdict):
                continue
            if q:
                target = " ".join(str(v or "") for v in (
                    job.get("subject"), job.get("reporter"), job_id,
                    job["iocs"].get("sender_address"),
                    " ".join(job["iocs"].get("domains") or []),
                    " ".join(s.get("id", "") for s in job["signals"]),
                )).lower()
                if q.lower() not in target:
                    continue
            rows.append(job)
        return rows

    def clean_filters(q: str, verdict: str, since: str, until: str) -> dict:
        """画面から来た条件を検査する。不正な値は条件なしとして扱う"""
        return {
            "q": q.strip()[:100],
            "verdict": verdict if verdict in VERDICT_JA else "",
            "since": since if _DATE_RE.fullmatch(since) else "",
            "until": until if _DATE_RE.fullmatch(until) else "",
        }

    def count(rows: list[dict]) -> dict[str, int]:
        return {v: sum(1 for r in rows if not r.get("pending") and r["verdict"] == v)
                for v in VERDICT_JA}

    def scale(job: dict) -> dict | None:
        """点数の目盛りを描くための座標を計算する（幅は 1000 とする）"""
        plus = [s for s in job["signals"] if (s.get("score") or 0) > 0]
        malicious = job.get("threshold_malicious") or 0
        if job.get("pending") or not malicious:
            return None
        th = scorer.cfg["thresholds"].get(job.get("mode"), {})
        top = max(malicious * 1.2, sum(s["score"] for s in plus))
        x, parts = 0.0, []
        for s in sorted(plus, key=lambda s: -s["score"]):
            w = s["score"] / top * 1000
            parts.append({"x": round(x, 1), "w": round(max(w - 3, 1), 1),
                          "mid": round(x + w / 2, 1), "id": s["id"],
                          "cat": s.get("category"), "wide": w > 45})
            x += w
        marks = [("疑わしい", th.get("suspicious")), ("悪性", malicious)]
        return {"parts": parts, "marks": [
            {"x": round(v / top * 1000, 1), "label": f"{n} {v}点"} for n, v in marks if v]}

    # ---- 出力 ----

    def page(name: str, status: int = 200, **ctx) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(**ctx), status)

    def download(name: str, filename: str, **ctx) -> HTMLResponse:
        """CSS まで1ファイルに収めた HTML を保存させる"""
        css = (HERE / "static" / "style.css").read_text(encoding="utf-8")
        html = env.get_template(name).render(
            css=Markup(css), csp=_CSP_REPORT,   # css は自分のファイルなので安全
            created=datetime.now(JST).strftime("%Y-%m-%d %H:%M"), **ctx)
        return HTMLResponse(html, headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Security-Policy": _CSP_REPORT,
        })

    def not_found() -> HTMLResponse:
        return page("message.html", 404, title="見つかりません",
                    text="この受付番号の解析結果はありません。保存期間を過ぎて削除された可能性があります。")

    def job_context(job: dict) -> dict:
        ids = [s.get("id", "") for s in job["signals"]]
        return {"job": job, "scale": scale(job),
                "measures": measures.for_signals(ids, job["verdict"])}

    app.mount("/gui/static", StaticFiles(directory=HERE / "static"), name="gui-static")

    @app.get("/", include_in_schema=False)
    @app.get("/gui", include_in_schema=False)
    def to_gui():
        return RedirectResponse("/gui/")

    @app.get("/gui/", response_class=HTMLResponse, include_in_schema=False)
    def history(q: str = "", verdict: str = "", since: str = "", until: str = "",
                page_no: int = Query(1, alias="page", ge=1)):
        f = clean_filters(q, verdict, since, until)
        # 件数の見出しは、判定で絞り込む前の数を出す
        rows = search(f["q"], "", f["since"], f["until"])
        counts = count(rows)
        total_all = len(rows)
        if f["verdict"]:
            rows = [r for r in rows if not r.get("pending") and r["verdict"] == f["verdict"]]
        pages = max(1, -(-len(rows) // PAGE_SIZE))
        page_no = min(page_no, pages)

        def link(**change) -> str:
            params = {k: v for k, v in {**f, **change}.items() if v}
            return urlencode(params)

        return page("history.html", f=f, counts=counts, total=len(rows),
                    total_all=total_all, page_no=page_no, pages=pages, link=link,
                    rows=rows[(page_no - 1) * PAGE_SIZE:page_no * PAGE_SIZE])

    @app.get("/gui/history-report", response_class=HTMLResponse, include_in_schema=False)
    def history_report(q: str = "", verdict: str = "", since: str = "", until: str = ""):
        f = clean_filters(q, verdict, since, until)
        rows = [r for r in search(**f) if not r.get("pending")]
        seen: dict[str, dict] = {}
        for r in rows:
            for s in r["signals"]:
                item = seen.setdefault(s["id"], {"id": s["id"], "label": s.get("label"), "n": 0})
                item["n"] += 1
        stamp = datetime.now(JST).strftime("%Y%m%d-%H%M")
        return download("history_report.html", f"phish-history-{stamp}.html",
                        f=f, counts=count(rows), total=len(rows),
                        rows=rows[:MAX_REPORT_ROWS],
                        top=sorted(seen.values(), key=lambda s: (-s["n"], s["id"]))[:10],
                        improvements=measures.improvements_by_frequency(rows))

    @app.get("/gui/jobs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
    def job_page(job_id: str):
        job = load(job_id) if _JOB_RE.fullmatch(job_id) else None
        return page("job.html", **job_context(job)) if job else not_found()

    @app.get("/gui/jobs/{job_id}/report", response_class=HTMLResponse, include_in_schema=False)
    def job_report(job_id: str):
        job = load(job_id) if _JOB_RE.fullmatch(job_id) else None
        if not job or job.get("pending"):
            return not_found()
        return download("job_report.html", f"phish-report-{job_id}.html", **job_context(job))

    @app.get("/gui/jobs/{job_id}/status", include_in_schema=False)
    def job_status(job_id: str):
        done = bool(_JOB_RE.fullmatch(job_id)
                    and (spool / f"{job_id}.result.json").exists())
        return {"done": done}

    @app.post("/gui/upload", include_in_schema=False)
    async def upload(request: Request, background: BackgroundTasks, kind: str = "original"):
        # 上限を超えたら、全部を読み切る前に止める
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_UPLOAD:
                return JSONResponse({"error": "30MB を超えるメールは登録できません"}, 413)
        # ヘッダーらしい行がなければ、メール以外のファイルとみなす
        if not re.match(rb"(?:\xef\xbb\xbf|\s)*(?:From |[!-9;-~]+:)", raw[:2000]):
            return JSONResponse({"error": "メールファイル（.eml）ではないようです"}, 400)

        def prepare() -> bytes:
            if kind == "original" and not _has_attached_mail(raw):
                return wrap_original(raw)
            return raw

        try:
            data = await run_in_threadpool(prepare)
            return {"job_id": accept_mail(data, "gui", background)}
        except OSError as e:
            log.error("検体の保存に失敗しました: %s", e)
            return JSONResponse({"error": "メールを保存できませんでした。空き容量と権限を確認してください"}, 500)

    @app.post("/gui/jobs/{job_id}/insight", include_in_schema=False)
    def make_insight(job_id: str):
        job = load(job_id) if _JOB_RE.fullmatch(job_id) else None
        original = spool / f"{job_id}.original.eml"
        if not job or job.get("pending") or not original.is_file():
            return JSONResponse({"error": "解析済みのメールが見つかりません"}, 404)
        if not _insight_lock.acquire(blocking=False):
            return JSONResponse({"error": "別の考察を作成中です。少し待ってからもう一度お試しください"}, 409)
        try:
            data = insight.create(job, original.read_bytes())
            # 書きかけのファイルを読まれないよう、別名で書いてから置き換える
            path = spool / f"{job_id}.insight.json"
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            return {"ok": True}
        except Exception as e:
            log.warning("AI 考察の作成に失敗 %s: %s", job_id, e)
            return JSONResponse({"error": f"AI 考察を作成できませんでした: {str(e)[:200]}"}, 502)
        finally:
            _insight_lock.release()

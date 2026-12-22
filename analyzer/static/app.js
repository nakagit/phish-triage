// phish-triage の画面用スクリプト。
// メールの内容は必ず textContent で表示し、innerHTML は使わない。
"use strict";

// サーバーに送り、失敗したら理由つきの例外にする
async function post(url, body) {
  let res;
  try {
    res = await fetch(url, { method: "POST", body });
  } catch {
    throw new Error("解析サービスに接続できません。サービスと SSH の接続を確認してください。");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `エラーが発生しました（${res.status}）`);
  return data;
}

const byId = (id) => document.getElementById(id);

// ---- メールの登録 ----
const form = byId("upload");
if (form) {
  const drop = byId("drop");
  const state = byId("upload-state");
  const button = form.querySelector("button");

  const send = async (files) => {
    if (!files.length) {
      state.textContent = "先にメールファイル（.eml）を選んでください。";
      return;
    }
    button.disabled = true;
    const kind = form.elements.kind.value;
    const errors = [];
    let last = "";
    let done = 0;
    // 1通ずつ順番に送る
    for (const file of files) {
      state.textContent = `登録しています（${done + 1} / ${files.length}）`;
      try {
        last = (await post(`/gui/upload?kind=${encodeURIComponent(kind)}`, file)).job_id;
      } catch (e) {
        errors.push(`${file.name}: ${e.message}`);
      }
      done += 1;
    }
    button.disabled = false;
    if (errors.length) {
      state.textContent = `${files.length - errors.length} 件を登録しました。登録できなかったもの:\n${errors.join("\n")}`;
    } else if (files.length === 1) {
      // #new を付けて開くと、解析後に AI 考察も自動で作る
      location.href = `/gui/jobs/${last}#new`;
    } else {
      location.href = "/gui/";
    }
  };

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    send([...byId("file").files]);
  });
  // 欄の外に落としたファイルをブラウザが開いてしまうのを防ぐ
  for (const type of ["dragover", "drop"]) {
    window.addEventListener(type, (e) => e.preventDefault());
  }
  drop.addEventListener("dragover", () => drop.classList.add("over"));
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    drop.classList.remove("over");
    if (!button.disabled) send([...e.dataTransfer.files]);
  });
}

// ---- 解析の完了待ち ----
const pending = byId("pending");
if (pending) {
  const timer = setInterval(async () => {
    try {
      const res = await fetch(pending.dataset.status);
      if ((await res.json()).done) {
        clearInterval(timer);
        location.reload();
      }
    } catch { /* 一時的に切れただけなら、次の回で確認する */ }
  }, 1500);
}

// ---- AI 考察 ----
const make = byId("make-insight");
if (make) {
  const state = byId("insight-state");
  const run = async () => {
    make.disabled = true;
    state.textContent = "作成しています。モデルによっては数分かかります。";
    try {
      await post(make.dataset.url);
      // 自動作成が繰り返されないよう、#new を外して開き直す
      history.replaceState(null, "", location.pathname);
      location.reload();
    } catch (e) {
      state.textContent = e.message;
      make.disabled = false;
    }
  };
  make.addEventListener("click", run);
  if (location.hash === "#new" && make.dataset.exists === "0") run();
}

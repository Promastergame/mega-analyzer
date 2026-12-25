(function (window) {
  "use strict";
  var ANALYZER_ORIGIN = "https://mega-analyzer.lol";
  // Same deployment on the Netlify default origin. The .lol domain is
  // blocked by some AV web filters on reputation alone (fresh cheap
  // TLD), so the analyzer must work identically from either origin.
  var ANALYZER_ORIGIN_NETLIFY = "https://mega-analyzer.netlify.app";
  var IDE_ORIGIN = "https://ide.mega-analyzer.lol";
  var local = window.location.origin === "http://127.0.0.1:18746";
  var isDeployedAnalyzer = window.location.origin === ANALYZER_ORIGIN || window.location.origin === ANALYZER_ORIGIN_NETLIFY;

  if (!isDeployedAnalyzer && !local) return;

  function ticket() {
    var bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    return Array.prototype.map.call(bytes, function (value) { return value.toString(16).padStart(2, "0"); }).join("");
  }

  async function openLocalProject(id, baseName, button, status, ru) {
    var label = button.querySelector?.(".decode-action-label") || button;
    var originalLabel = label.textContent;
    var token = ticket();
    var url = "/ide/#project=" + token;
    var popup = window.open(url, "_blank");
    button.disabled = true;
    label.textContent = ru ? "Готовим проект…" : "Preparing project…";
    status.textContent = ru ? "Подготавливаем ZIP для редактора." : "Preparing the ZIP for the editor.";
    var cache;
    var key = window.location.origin + "/ide-transfer/" + token;
    try {
      cache = await window.caches.open("mega-analyzer-ide-transfer-v1");
      var expiresBefore = Date.now() - 10 * 60 * 1000;
      for (var request of await cache.keys()) {
        var saved = await cache.match(request);
        if (saved && Number(saved.headers.get("X-Mega-Created")) < expiresBefore) {
          await cache.delete(request);
        }
      }
      var result = await window.fetch("/api/artifacts/" + encodeURIComponent(id) + "/archive.zip");
      if (!result.ok) throw Error("archive");
      var blob = await result.blob();
      await cache.put(key, new Response(blob, {
        headers: {
          "Content-Type": "application/zip",
          "X-Mega-Project": encodeURIComponent(baseName),
          "X-Mega-Created": String(Date.now())
        }
      }));
      status.textContent = ru ? "ZIP передан в редактор." : "ZIP sent to the editor.";
      if (!popup) window.location.assign(url);
    } catch (_) {
      status.textContent = ru
        ? "Не удалось передать проект в IDE. Скачай ZIP результата и открой его в редакторе."
        : "Could not open the project in the IDE. Download the result ZIP and open it in the editor.";
      if (cache) {
        await cache.put(key, new Response(null, {
          headers: { "X-Mega-Failed": "1", "X-Mega-Created": String(Date.now()) }
        })).catch(function () {});
      }
    } finally {
      button.disabled = false;
      label.textContent = originalLabel;
    }
  }

  function openDecodedInIDE(id, baseName, button, status) {
    if (button.disabled) return;
    var ru = uiLang === "ru";
    if (local || isDeployedAnalyzer) {
      void openLocalProject(id, baseName, button, status, ru);
      return;
    }
    status.textContent = "";
    var token = ticket();
    var popup = window.open(IDE_ORIGIN + "/?from=mega-analyzer&ticket=" + token, "_blank");
    if (!popup) {
      status.textContent = ru ? "Браузер заблокировал вкладку. Разреши всплывающие окна или скачай ZIP." : "Your browser blocked the new tab. Allow pop-ups or download the ZIP.";
      return;
    }

    var phase = "opening", timer;
    var label = button.querySelector?.(".decode-action-label") || button;
    var originalLabel = label.textContent;
    button.disabled = true;
    label.textContent = ru ? "Открываем IDE…" : "Opening IDE…";

    function finish(message) {
      if (phase === "finished") return;
      phase = "finished";
      clearTimeout(timer);
      window.removeEventListener("message", receive);
      button.disabled = false;
      label.textContent = originalLabel;
      status.textContent = message;
    }

    function receive(event) {
      if (event.origin !== IDE_ORIGIN || event.source !== popup || !event.data || event.data.ticket !== token) return;
      if (event.data.type === "apked:ready" && phase === "opening") {
        phase = "preparing";
        label.textContent = ru ? "Готовим ZIP…" : "Preparing ZIP…";
        clearTimeout(timer);
        timer = setTimeout(function () {
          finish(ru ? "Не удалось завершить передачу. Скачай ZIP и открой его в IDE." : "Transfer did not finish. Download the ZIP and open it in the IDE.");
        }, 120000);
        window.fetch("/api/artifacts/" + encodeURIComponent(id) + "/archive.zip").then(function (response) {
          if (!response.ok) throw Error("archive");
          return response.arrayBuffer();
        }).then(function (bytes) {
          if (phase !== "preparing") return;
          if (popup.closed) {
            finish(ru ? "Вкладка IDE закрылась. Открой проект ещё раз." : "The IDE tab closed. Open the project again.");
            return;
          }
          popup.postMessage({ type: "apked:open-project", ticket: token, name: baseName, bytes: bytes }, IDE_ORIGIN, [bytes]);
          phase = "sent";
          label.textContent = ru ? "Открываем проект…" : "Opening project…";
        }).catch(function () {
          if (phase === "finished") return;
          try { popup.postMessage({ type: "apked:open-failed", ticket: token }, IDE_ORIGIN); } catch (_) {}
          finish(ru ? "Не удалось передать ZIP. Скачай архив и открой его в IDE." : "Could not send the ZIP. Download it and open it in the IDE.");
        });
      } else if (event.data.type === "apked:accepted" && phase === "sent") {
        finish(ru ? "Проект открыт в IDE." : "Project opened in the IDE.");
      } else if (event.data.type === "apked:rejected" && phase === "sent") {
        finish(ru ? "IDE не смогла открыть ZIP. Архив можно скачать." : "The IDE could not open this ZIP. You can still download the archive.");
      }
    }

    window.addEventListener("message", receive);
    timer = setTimeout(function () {
      finish(ru ? "IDE не ответила. Скачай ZIP и открой его в IDE." : "The IDE did not respond. Download the ZIP and open it in the IDE.");
    }, 30000);
  }

  window.openDecodedInIDE = openDecodedInIDE;
})(window);

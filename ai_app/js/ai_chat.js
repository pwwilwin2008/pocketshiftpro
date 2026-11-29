(function () {
  const STORAGE_KEY = "ps_ai_threads_v1";
  let threads = [];
  let activeThreadId = null;
  let activeMode = "general";
  let activeController = null;
  let isStreaming = false;

  const MODE_LABELS = {
    general: "General Mode",
    student: "Student Mode",
    merchant: "Merchant Mode",
  };

  function generateId() {
    return "t_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 7);
  }

  function loadThreads() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = JSON.parse(raw || "[]");
      if (Array.isArray(parsed)) {
        threads = parsed.filter((t) => t && typeof t.id === "string" && Array.isArray(t.messages));
      }
    } catch {
      threads = [];
    }
    if (!threads.length) {
      createNewThread(false);
    } else {
      activeThreadId = threads[0].id;
      activeMode = threads[0].mode || "general";
    }
  }

  function saveThreads() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(threads.slice(0, 30)));
    } catch {}
  }

  function getActiveThread() {
    let found = threads.find((t) => t.id === activeThreadId);
    if (!found) {
      found = createNewThread(false);
    }
    return found;
  }

  function createNewThread(renderNow = true) {
    if (isStreaming) stopStreaming();
    const thread = {
      id: generateId(),
      title: "New Chat",
      mode: activeMode,
      messages: [],
      updatedAt: Date.now(),
    };
    threads.unshift(thread);
    activeThreadId = thread.id;
    saveThreads();
    if (renderNow) {
      renderSidebarThreads();
      renderConversation();
      document.getElementById("gptPromptInput")?.focus();
      closeSidebar();
    }
    return thread;
  }

  function closeSidebar() {
    document.getElementById("gptSidebar")?.classList.remove("open");
    document.getElementById("gptDrawerOverlay")?.classList.remove("open");
  }

  function updateModeChrome() {
    const badge = document.getElementById("gptActiveModeBadge");
    if (badge) {
      badge.textContent = MODE_LABELS[activeMode] || "General Mode";
      badge.className = `status-label ${
        activeMode === "merchant" ? "pending" : activeMode === "student" ? "brand" : "verified"
      }`;
    }
    document.querySelectorAll(".gpt-mode-btn").forEach((btn) => {
      btn.classList.toggle("selected", btn.dataset.mode === activeMode);
    });
  }

  // --- SAFE MARKDOWN TO HTML RENDERER (XSS-safe: escapes HTML first) ---
  function renderInlineMarkdown(escapedLine) {
    let html = escapedLine;
    // Inline code
    html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
    // Bold
    html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    // Italic
    html = html.replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, "$1<em>$2</em>");
    // Markdown links (http/https only)
    html = html.replace(
      /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener noreferrer" style="color:var(--emerald); text-decoration:underline;">$1</a>'
    );
    return html;
  }

  function renderMarkdownSafe(rawText) {
    const text = String(rawText || "").replace(/\r\n/g, "\n");
    const codeBlocks = [];
    const placeholderText = text.replace(/```([a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g, (_m, lang, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push({
        lang: (lang || "code").trim(),
        code: String(code || "").replace(/\n$/, ""),
      });
      return `\n@@CODEBLOCK_${idx}@@\n`;
    });

    const lines = placeholderText.split("\n");
    let out = [];
    let inUl = false;
    let inOl = false;
    let tableBuffer = [];

    const closeLists = () => {
      if (inUl) {
        out.push("</ul>");
        inUl = false;
      }
      if (inOl) {
        out.push("</ol>");
        inOl = false;
      }
    };

    const flushTable = () => {
      if (!tableBuffer.length) return;
      const rows = tableBuffer
        .map((line) =>
          line
            .trim()
            .replace(/^\||\|$/g, "")
            .split("|")
            .map((c) => c.trim())
        )
        .filter((cells) => cells.length > 0);
      tableBuffer = [];
      if (rows.length < 2) {
        rows.forEach((r) => out.push(`<p>${renderInlineMarkdown(window.escapeHtml(r.join(" | ")))}</p>`));
        return;
      }
      const header = rows[0];
      const bodyRows = rows.slice(1).filter((r) => !r.every((c) => /^:?-{2,}:?$/.test(c)));
      out.push(
        `<table><thead><tr>${header
          .map((h) => `<th>${renderInlineMarkdown(window.escapeHtml(h))}</th>`)
          .join("")}</tr></thead><tbody>${bodyRows
          .map(
            (r) =>
              `<tr>${r
                .map((c) => `<td>${renderInlineMarkdown(window.escapeHtml(c))}</td>`)
                .join("")}</tr>`
          )
          .join("")}</tbody></table>`
      );
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();

      if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
        closeLists();
        tableBuffer.push(trimmed);
        continue;
      } else {
        flushTable();
      }

      const codeMatch = trimmed.match(/^@@CODEBLOCK_(\d+)@@$/);
      if (codeMatch) {
        closeLists();
        const block = codeBlocks[Number(codeMatch[1])];
        const safeCode = window.escapeHtml(block.code);
        out.push(
          `<div class="gpt-code-wrap"><div class="gpt-code-bar"><span>${window.escapeHtml(
            block.lang
          )}</span><button type="button" class="btn btn-ghost btn-sm gpt-copy-code-btn" style="padding:2px 8px; font-size:0.72rem;" data-code="${safeCode.replace(
            /"/g,
            "&quot;"
          )}">Copy</button></div><pre><code>${safeCode}</code></pre></div>`
        );
        continue;
      }

      if (!trimmed) {
        closeLists();
        continue;
      }

      const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (headingMatch) {
        closeLists();
        const level = Math.min(4, Math.max(2, headingMatch[1].length + 1));
        out.push(`<h${level}>${renderInlineMarkdown(window.escapeHtml(headingMatch[2]))}</h${level}>`);
        continue;
      }

      const ulMatch = trimmed.match(/^[-*•]\s+(.+)$/);
      if (ulMatch) {
        if (inOl) {
          out.push("</ol>");
          inOl = false;
        }
        if (!inUl) {
          out.push("<ul>");
          inUl = true;
        }
        out.push(`<li>${renderInlineMarkdown(window.escapeHtml(ulMatch[1]))}</li>`);
        continue;
      }

      const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
      if (olMatch) {
        if (inUl) {
          out.push("</ul>");
          inUl = false;
        }
        if (!inOl) {
          out.push("<ol>");
          inOl = true;
        }
        out.push(`<li>${renderInlineMarkdown(window.escapeHtml(olMatch[1]))}</li>`);
        continue;
      }

      closeLists();
      out.push(`<p>${renderInlineMarkdown(window.escapeHtml(trimmed))}</p>`);
    }

    flushTable();
    closeLists();
    return out.join("");
  }

  function wireCodeCopyButtons(root) {
    root.querySelectorAll(".gpt-copy-code-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const code = btn.closest(".gpt-code-wrap")?.querySelector("pre code")?.textContent || "";
          await navigator.clipboard.writeText(code);
          btn.textContent = "Copied ✓";
          setTimeout(() => (btn.textContent = "Copy"), 1500);
        } catch {
          window.psToast("Unable to copy code.", "warning");
        }
      });
    });
  }

  function renderSidebarThreads() {
    const listEl = document.getElementById("gptThreadList");
    if (!listEl) return;
    listEl.innerHTML = threads
      .map(
        (t) => `
        <div class="gpt-thread-item ${t.id === activeThreadId ? "active" : ""}" data-thread-id="${window.escapeHtml(
          t.id
        )}" role="listitem">
          <span class="gpt-thread-title" title="${window.escapeHtml(t.title)}">${window.escapeHtml(
          t.title
        )}</span>
          <button type="button" class="gpt-thread-del" data-del-id="${window.escapeHtml(
            t.id
          )}" aria-label="Delete chat '${window.escapeHtml(t.title)}'">✕</button>
        </div>`
      )
      .join("");

    listEl.querySelectorAll(".gpt-thread-item").forEach((item) => {
      item.addEventListener("click", (e) => {
        if (e.target.closest(".gpt-thread-del")) return;
        if (isStreaming) stopStreaming();
        activeThreadId = item.dataset.threadId;
        const t = getActiveThread();
        activeMode = t.mode || "general";
        updateModeChrome();
        renderSidebarThreads();
        renderConversation();
        closeSidebar();
      });
    });

    listEl.querySelectorAll(".gpt-thread-del").forEach((delBtn) => {
      delBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        const id = delBtn.dataset.delId;
        if (id === activeThreadId && isStreaming) stopStreaming();
        threads = threads.filter((t) => t.id !== id);
        if (!threads.length) {
          createNewThread(false);
        } else if (activeThreadId === id) {
          activeThreadId = threads[0].id;
        }
        saveThreads();
        renderSidebarThreads();
        renderConversation();
      });
    });
  }

  function scrollToBottom() {
    const scrollArea = document.getElementById("gptScrollArea");
    if (scrollArea) {
      scrollArea.scrollTop = scrollArea.scrollHeight;
    }
  }

  function renderConversation() {
    const thread = getActiveThread();
    const welcome = document.getElementById("gptWelcomeView");
    const list = document.getElementById("gptMessagesList");
    if (!welcome || !list) return;

    if (!thread.messages.length) {
      welcome.classList.remove("hidden");
      list.classList.add("hidden");
      list.innerHTML = "";
      return;
    }

    welcome.classList.add("hidden");
    list.classList.remove("hidden");

    list.innerHTML = thread.messages
      .map((m, idx) => {
        if (m.role === "user") {
          return `
          <div class="gpt-msg-row user">
            <div class="gpt-msg-user">${window.escapeHtml(m.content)}</div>
          </div>`;
        }
        const isLast = idx === thread.messages.length - 1;
        const bodyHtml = m.isError
          ? `<div class="notice notice-danger">${window.escapeHtml(m.content)}</div>`
          : `<div class="gpt-prose">${renderMarkdownSafe(m.content)}${
              m.streaming ? '<span class="gpt-cursor"></span>' : ""
            }</div>`;
        const actionsHtml = !m.streaming
          ? `<div class="gpt-msg-actions">
              <button type="button" class="btn btn-ghost btn-sm gpt-copy-msg-btn" data-msg-idx="${idx}" style="padding:4px 9px; font-size:0.74rem;">Copy</button>
              ${
                isLast
                  ? `<button type="button" class="btn btn-ghost btn-sm gpt-regen-btn" style="padding:4px 9px; font-size:0.74rem;">Regenerate</button>`
                  : ""
              }
            </div>`
          : "";

        return `
        <div class="gpt-msg-row assistant" data-msg-idx="${idx}">
          <div class="gpt-avatar" aria-hidden="true">PS</div>
          <div class="gpt-msg-assistant">
            ${bodyHtml}
            ${actionsHtml}
          </div>
        </div>`;
      })
      .join("");

    wireCodeCopyButtons(list);

    list.querySelectorAll(".gpt-copy-msg-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const msg = thread.messages[Number(btn.dataset.msgIdx)];
        if (!msg) return;
        try {
          await navigator.clipboard.writeText(msg.content || "");
          btn.textContent = "Copied ✓";
          setTimeout(() => (btn.textContent = "Copy"), 1500);
        } catch {
          window.psToast("Unable to copy response.", "warning");
        }
      });
    });

    list.querySelectorAll(".gpt-regen-btn").forEach((btn) => {
      btn.addEventListener("click", () => regenerateLastReply());
    });

    scrollToBottom();
  }

  function setStreamingUi(streaming) {
    isStreaming = streaming;
    document.getElementById("gptSendBtn")?.classList.toggle("hidden", streaming);
    document.getElementById("gptStopBtn")?.classList.toggle("hidden", !streaming);
    const input = document.getElementById("gptPromptInput");
    if (input) input.disabled = streaming;
  }

  function stopStreaming() {
    if (activeController) {
      try {
        activeController.abort();
      } catch {}
      activeController = null;
    }
    const thread = getActiveThread();
    const last = thread.messages[thread.messages.length - 1];
    if (last && last.role === "assistant" && last.streaming) {
      last.streaming = false;
      if (!last.content.trim()) {
        last.content = "_Generation stopped._";
      }
      saveThreads();
      renderConversation();
    }
    setStreamingUi(false);
  }

  async function streamAssistantResponse() {
    const thread = getActiveThread();
    const historyForApi = thread.messages
      .filter((m) => !m.isError && m.content && !m.streaming)
      .map((m) => ({ role: m.role, content: m.content }));

    const assistantMsg = { role: "assistant", content: "", streaming: true, isError: false };
    thread.messages.push(assistantMsg);
    thread.updatedAt = Date.now();
    renderConversation();
    setStreamingUi(true);

    activeController = new AbortController();
    const lang = document.getElementById("aiLangSelect")?.value || "en";
    const model = document.getElementById("aiModelSelect")?.value || "gemini-4-hydrogen";

    try {
      const res = await fetch("/api/ai/chat/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: activeController.signal,
        body: JSON.stringify({
          messages: historyForApi,
          language: lang,
          mode: activeMode,
          model,
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `PocketShift AI returned status ${res.status}`);
      }

      const reader = res.body?.getReader();
      if (!reader) throw new Error("Streaming response unavailable in this browser.");

      const decoder = new TextDecoder();
      let buffer = "";

      const processEventBlock = (ev) => {
        const line = ev.split("\n").find((l) => l.startsWith("data: "));
        if (!line) return false;
        const payloadStr = line.slice(6).trim();
        if (!payloadStr) return false;
        let parsed = null;
        try {
          parsed = JSON.parse(payloadStr);
        } catch {
          return false;
        }
        if (parsed.error) {
          throw new Error(parsed.error);
        }
        if (typeof parsed.delta === "string" && parsed.delta) {
          assistantMsg.content += parsed.delta;
          const lastProse = document.querySelector(
            `#gptMessagesList .gpt-msg-row[data-msg-idx="${thread.messages.length - 1}"] .gpt-prose`
          );
          if (lastProse) {
            lastProse.innerHTML =
              renderMarkdownSafe(assistantMsg.content) + '<span class="gpt-cursor"></span>';
            scrollToBottom();
          } else {
            renderConversation();
          }
        }
        return Boolean(parsed.done);
      };

      let streamDone = false;
      while (!streamDone) {
        const { done, value } = await reader.read();
        if (done) {
          if (buffer.trim()) {
            processEventBlock(buffer.replace(/\r\n/g, "\n"));
          }
          break;
        }
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
        const events = buffer.split("\n\n");
        buffer = events.pop() || "";

        for (const ev of events) {
          if (processEventBlock(ev)) {
            streamDone = true;
            break;
          }
        }
      }

      assistantMsg.streaming = false;
      if (!assistantMsg.content.trim()) {
        assistantMsg.isError = true;
        assistantMsg.content = "No response was returned by PocketShift AI. Please try again.";
      }
    } catch (err) {
      if (err && err.name === "AbortError") {
        assistantMsg.streaming = false;
      } else {
        assistantMsg.streaming = false;
        assistantMsg.isError = true;
        assistantMsg.content = err?.message || "PocketShift AI is temporarily unavailable.";
      }
    } finally {
      activeController = null;
      setStreamingUi(false);
      saveThreads();
      renderConversation();
      document.getElementById("gptPromptInput")?.focus();
    }
  }

  async function sendPrompt(rawText) {
    const text = String(rawText || "").trim();
    if (!text || isStreaming) return;
    const thread = getActiveThread();
    if (!thread.messages.length) {
      thread.title = text.length > 42 ? text.slice(0, 42) + "..." : text;
    }
    thread.mode = activeMode;
    thread.messages.push({ role: "user", content: text });
    thread.updatedAt = Date.now();
    // Move active thread to top
    threads = [thread, ...threads.filter((t) => t.id !== thread.id)];
    saveThreads();
    renderSidebarThreads();

    const input = document.getElementById("gptPromptInput");
    if (input) {
      input.value = "";
      input.style.height = "auto";
    }

    await streamAssistantResponse();
  }

  async function regenerateLastReply() {
    if (isStreaming) return;
    const thread = getActiveThread();
    if (!thread.messages.length) return;
    if (thread.messages[thread.messages.length - 1].role === "assistant") {
      thread.messages.pop();
    }
    if (!thread.messages.length) return;
    saveThreads();
    await streamAssistantResponse();
  }

  function setupVoiceInput() {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    const voiceBtn = document.getElementById("gptVoiceBtn");
    if (!SpeechRec || !voiceBtn) return;
    voiceBtn.classList.remove("hidden");

    let recognition = null;
    let listening = false;

    voiceBtn.addEventListener("click", () => {
      if (listening && recognition) {
        recognition.stop();
        return;
      }
      recognition = new SpeechRec();
      recognition.lang = document.getElementById("aiLangSelect")?.value || "en-IN";
      recognition.interimResults = false;
      recognition.maxAlternatives = 1;
      listening = true;
      voiceBtn.textContent = "⏺";
      voiceBtn.classList.add("btn-danger");

      recognition.onresult = (event) => {
        const transcript = event.results?.[0]?.[0]?.transcript || "";
        const input = document.getElementById("gptPromptInput");
        if (input && transcript) {
          input.value = (input.value ? input.value + " " : "") + transcript;
          autoResizeTextarea(input);
          input.focus();
        }
      };
      recognition.onerror = () => {
        window.psToast("Voice capture cancelled or microphone blocked.", "warning");
      };
      recognition.onend = () => {
        listening = false;
        voiceBtn.textContent = "🎤";
        voiceBtn.classList.remove("btn-danger");
      };
      try {
        recognition.start();
      } catch {
        listening = false;
      }
    });
  }

  function autoResizeTextarea(el) {
    el.style.height = "auto";
    el.style.height = Math.min(160, Math.max(26, el.scrollHeight)) + "px";
  }

  async function init() {
    await window.psI18n.initLanguageSelector("aiLangSelect", "ps_ai_lang");
    loadThreads();
    updateModeChrome();
    renderSidebarThreads();
    renderConversation();
    setupVoiceInput();

    // Check URL ?q=... or ?mode=...
    const params = new URLSearchParams(window.location.search);
    const reqMode = params.get("mode");
    if (reqMode && MODE_LABELS[reqMode]) {
      activeMode = reqMode;
      updateModeChrome();
    }
    const initialQ = (params.get("q") || "").trim();
    if (initialQ) {
      createNewThread(true);
      sendPrompt(initialQ);
    }

    document.getElementById("gptNewChatBtn")?.addEventListener("click", () => createNewThread(true));
    document.getElementById("gptClearThreadBtn")?.addEventListener("click", () => {
      if (isStreaming) stopStreaming();
      const t = getActiveThread();
      t.messages = [];
      t.title = "New Chat";
      saveThreads();
      renderSidebarThreads();
      renderConversation();
    });

    document.querySelectorAll(".gpt-mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeMode = btn.dataset.mode || "general";
        const t = getActiveThread();
        t.mode = activeMode;
        saveThreads();
        updateModeChrome();
      });
    });

    document.querySelectorAll(".gpt-starter-card").forEach((card) => {
      card.addEventListener("click", () => {
        const prompt = card.dataset.prompt || "";
        if (prompt) sendPrompt(prompt);
      });
    });

    const input = document.getElementById("gptPromptInput");
    input?.addEventListener("input", () => autoResizeTextarea(input));
    input?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendPrompt(input.value);
      }
    });

    document.getElementById("gptSendBtn")?.addEventListener("click", () => {
      sendPrompt(document.getElementById("gptPromptInput")?.value || "");
    });
    document.getElementById("gptStopBtn")?.addEventListener("click", stopStreaming);

    // Mobile drawer
    document.getElementById("gptOpenSidebarBtn")?.addEventListener("click", () => {
      document.getElementById("gptSidebar")?.classList.add("open");
      document.getElementById("gptDrawerOverlay")?.classList.add("open");
    });
    document.getElementById("gptCloseSidebarBtn")?.addEventListener("click", closeSidebar);
    document.getElementById("gptDrawerOverlay")?.addEventListener("click", closeSidebar);
  }

  init();
})();

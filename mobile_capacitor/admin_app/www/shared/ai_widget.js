(function () {
  if (document.getElementById("psFloatingAiRoot")) return;

  const currentScript = document.currentScript;
  const defaultMode =
    currentScript?.getAttribute("data-default-mode") === "student"
      ? "student"
      : currentScript?.getAttribute("data-default-mode") === "merchant"
        ? "merchant"
        : "general";

  const STORAGE_KEY = `ps_ai_drawer_history_${defaultMode}_v1`;
  let activeMode = defaultMode;
  let activeModel = "gemini-4-hydrogen";
  let history = [];
  let controller = null;
  let isOpen = false;

  const ROLE_STARTERS = {
    student: [
      "Write a short shift intro note for a local cafe job",
      "Help format my 4-hour Work Progress Report",
      "How does the ₹100/year Student Pass work?",
    ],
    merchant: [
      "Draft an offline weekend counter helper vacancy",
      "Write a shift confirmation WhatsApp message",
      "How do I verify a student's Arrival OTP?",
    ],
    general: [
      "Explain how PocketShift Dual UPI & KYC work",
      "Help me plan a productive study & work schedule",
      "Write clean Python code to sort a list of jobs",
    ],
  };

  function safeEsc(str) {
    if (typeof window.escapeHtml === "function") return window.escapeHtml(str);
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatMd(raw) {
    const safe = safeEsc(raw || "");
    return safe
      .replace(/```[a-zA-Z0-9_-]*\n?([\s\S]*?)```/g, "<pre><code>$1</code></pre>")
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\n/g, "<br>");
  }

  function loadHistory() {
    try {
      const parsed = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
      if (Array.isArray(parsed)) {
        history = parsed
          .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
          .slice(-24);
      }
    } catch {
      history = [];
    }
  }

  function saveHistory() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(-24)));
    } catch {}
  }

  const root = document.createElement("div");
  root.id = "psFloatingAiRoot";
  root.innerHTML = `
    <button
      id="psChatFab"
      type="button"
      class="ps-chat-fab"
      aria-label="Open PocketShift AI Assistant"
      aria-expanded="false"
      aria-controls="psChatDrawer"
    >
      <span class="ps-chat-fab-badge" aria-hidden="true">PS</span>
      <span>PocketShift AI</span>
    </button>

    <section
      id="psChatDrawer"
      class="ps-chat-drawer hidden"
      role="dialog"
      aria-label="PocketShift AI Multi-Turn Assistant"
    >
      <header class="ps-chat-drawer-head">
        <div style="display:flex; align-items:center; gap:8px;">
          <span class="brand-mark" style="width:28px; height:28px; font-size:0.74rem;">PS</span>
          <div>
            <div style="font-family:var(--font-display); font-weight:800; font-size:0.92rem; color:#f8fafc; line-height:1.1;">
              PocketShift AI
            </div>
            <div style="font-size:0.7rem; color:#cbd5e1;">Multi-Turn Assistant</div>
          </div>
        </div>
        <div style="display:flex; align-items:center; gap:6px;">
          <a href="/ai/?mode=${encodeURIComponent(defaultMode)}" class="btn btn-ghost btn-sm" style="padding:4px 8px; font-size:0.72rem; color:#e2e8f0; border-color:rgba(255,255,255,0.2);" title="Open full screen">↗ Full</a>
          <button id="psChatClearBtn" type="button" class="btn btn-ghost btn-sm" style="padding:4px 8px; font-size:0.72rem; color:#e2e8f0; border-color:rgba(255,255,255,0.2);">Clear</button>
          <button id="psChatCloseBtn" type="button" class="btn btn-ghost btn-sm" aria-label="Close PocketShift AI" style="padding:4px 8px; font-size:0.8rem; color:#e2e8f0; border-color:rgba(255,255,255,0.2);">✕</button>
        </div>
      </header>

      <div class="ps-chat-toolbar">
        <select id="psChatModeSelect" aria-label="Assistant Role" class="ps-chat-select">
          <option value="general">General Assistant</option>
          <option value="student">Student Helper</option>
          <option value="merchant">Merchant Helper</option>
        </select>
        <select id="psChatModelSelect" aria-label="AI Speed" class="ps-chat-select">
          <option value="gemini-4-hydrogen">Balanced (Gemini 4 Hydrogen)</option>
          <option value="gemini-3.1-flash-lite">Fast (Gemini 3.1 Flash Lite)</option>
        </select>
      </div>

      <div id="psChatThread" class="ps-chat-thread" aria-live="polite"></div>

      <div id="psChatStarters" class="ps-chat-starters"></div>

      <div class="ps-chat-composer">
        <input
          id="psChatInput"
          type="text"
          placeholder="Ask PocketShift AI anything..."
          aria-label="Ask PocketShift AI anything"
        />
        <button id="psChatStopBtn" type="button" class="btn btn-danger btn-sm hidden">Stop</button>
        <button id="psChatSendBtn" type="button" class="btn btn-primary btn-sm">Send ↑</button>
      </div>
    </section>
  `;
  document.body.appendChild(root);

  const fab = document.getElementById("psChatFab");
  const drawer = document.getElementById("psChatDrawer");
  const threadEl = document.getElementById("psChatThread");
  const startersEl = document.getElementById("psChatStarters");
  const modeSelect = document.getElementById("psChatModeSelect");
  const modelSelect = document.getElementById("psChatModelSelect");
  const inputEl = document.getElementById("psChatInput");
  const sendBtn = document.getElementById("psChatSendBtn");
  const stopBtn = document.getElementById("psChatStopBtn");

  modeSelect.value = activeMode;
  modelSelect.value = activeModel;

  function setStreaming(active) {
    sendBtn.classList.toggle("hidden", active);
    stopBtn.classList.toggle("hidden", !active);
    inputEl.disabled = active;
  }

  function renderStarters() {
    const prompts = ROLE_STARTERS[activeMode] || ROLE_STARTERS.general;
    startersEl.classList.toggle("hidden", history.length > 0);
    startersEl.innerHTML = prompts
      .map(
        (p) =>
          `<button type="button" class="ps-chat-starter-btn" data-prompt="${safeEsc(p)}">${safeEsc(p)}</button>`
      )
      .join("");
    startersEl.querySelectorAll(".ps-chat-starter-btn").forEach((btn) => {
      btn.addEventListener("click", () => sendMessage(btn.dataset.prompt || ""));
    });
  }

  function renderThread() {
    if (!history.length) {
      const roleLabel =
        activeMode === "student"
          ? "Student Helper"
          : activeMode === "merchant"
            ? "Merchant Helper"
            : "General Assistant";
      threadEl.innerHTML = `
        <div class="ps-chat-bubble assistant">
          Hi! I’m <strong>PocketShift AI</strong> (${safeEsc(roleLabel)}). Ask me anything about shifts, hiring, work reports, coding, study help, or general questions.
        </div>`;
    } else {
      threadEl.innerHTML = history
        .map((m) =>
          m.role === "user"
            ? `<div class="ps-chat-bubble user">${safeEsc(m.content)}</div>`
            : `<div class="ps-chat-bubble assistant ${m.isError ? "error" : ""}">${
                m.isError ? safeEsc(m.content) : formatMd(m.content)
              }${m.streaming ? '<span class="gpt-cursor"></span>' : ""}</div>`
        )
        .join("");
    }
    renderStarters();
    threadEl.scrollTop = threadEl.scrollHeight;
  }

  async function sendMessage(rawText) {
    const text = String(rawText || "").trim();
    if (!text || controller) return;
    inputEl.value = "";

    const apiMessages = history
      .filter((m) => !m.isError && m.content && !m.streaming)
      .map((m) => ({ role: m.role, content: m.content }));
    apiMessages.push({ role: "user", content: text });

    history.push({ role: "user", content: text });
    const assistantMsg = { role: "assistant", content: "", streaming: true, isError: false };
    history.push(assistantMsg);
    renderThread();

    controller = new AbortController();
    setStreaming(true);

    try {
      const apiBase = typeof window.PS_API_BASE === "string" ? window.PS_API_BASE : "";
      const lang =
        typeof window.psI18n?.getCurrentLang === "function" ? window.psI18n.getCurrentLang() : "en";
      const res = await fetch(`${apiBase}/api/ai/chat/stream`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          messages: apiMessages,
          mode: activeMode,
          model: activeModel,
          language: lang,
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `PocketShift AI returned status ${res.status}`);
      }

      const reader = res.body?.getReader();
      if (!reader) throw new Error("Streaming unavailable in this browser.");
      const decoder = new TextDecoder();
      let buf = "";

      const processPart = (part) => {
        const line = part.split("\n").find((l) => l.startsWith("data: "));
        if (!line) return false;
        let payload = null;
        try {
          payload = JSON.parse(line.slice(6).trim());
        } catch {
          return false;
        }
        if (payload.error) throw new Error(payload.error);
        if (payload.delta) {
          assistantMsg.content += payload.delta;
          const lastBubble = threadEl.lastElementChild;
          if (lastBubble && lastBubble.classList.contains("assistant")) {
            lastBubble.innerHTML = formatMd(assistantMsg.content) + '<span class="gpt-cursor"></span>';
            threadEl.scrollTop = threadEl.scrollHeight;
          }
        }
        return Boolean(payload.done);
      };

      let doneAll = false;
      while (!doneAll) {
        const { done, value } = await reader.read();
        if (done) {
          if (buf.trim()) processPart(buf.replace(/\r\n/g, "\n"));
          break;
        }
        buf += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
        const parts = buf.split("\n\n");
        buf = parts.pop() || "";
        for (const part of parts) {
          if (processPart(part)) {
            doneAll = true;
            break;
          }
        }
      }

      assistantMsg.streaming = false;
      if (!assistantMsg.content.trim()) {
        assistantMsg.isError = true;
        assistantMsg.content = "No response was returned. Please try again.";
      }
    } catch (err) {
      assistantMsg.streaming = false;
      if (err && err.name === "AbortError") {
        if (!assistantMsg.content.trim()) assistantMsg.content = "Generation stopped.";
      } else {
        assistantMsg.isError = true;
        assistantMsg.content = err?.message || "Unable to reach PocketShift AI right now.";
      }
    } finally {
      controller = null;
      setStreaming(false);
      saveHistory();
      renderThread();
      if (isOpen) inputEl.focus();
    }
  }

  function toggleDrawer(force) {
    isOpen = typeof force === "boolean" ? force : !isOpen;
    drawer.classList.toggle("hidden", !isOpen);
    fab.setAttribute("aria-expanded", String(isOpen));
    if (isOpen) {
      renderThread();
      setTimeout(() => inputEl.focus(), 50);
    }
  }

  fab.addEventListener("click", () => toggleDrawer());
  document.getElementById("psChatCloseBtn")?.addEventListener("click", () => toggleDrawer(false));
  document.getElementById("psChatClearBtn")?.addEventListener("click", () => {
    if (controller) controller.abort();
    history = [];
    saveHistory();
    renderThread();
  });
  modeSelect.addEventListener("change", () => {
    activeMode = modeSelect.value || defaultMode;
    renderThread();
  });
  modelSelect.addEventListener("change", () => {
    activeModel = modelSelect.value || "gemini-4-hydrogen";
  });
  sendBtn.addEventListener("click", () => sendMessage(inputEl.value));
  stopBtn.addEventListener("click", () => controller?.abort());
  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      sendMessage(inputEl.value);
    }
  });

  loadHistory();
  renderThread();
})();

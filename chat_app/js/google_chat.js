/* PocketShift — Google Chat Workspace Integration (Client-Side OAuth + REST API v1) */
(() => {
  const CHAT_API_BASE = "https://chat.googleapis.com/v1";
  const QUICK_REACTIONS = ["👍", "🎉", "❤️", "✅"];

  const state = {
    user: null,
    accessToken: null,
    spaces: [],
    filteredSpaces: [],
    activeSpace: null,
    messages: [],
    members: [],
    editingMessage: null,
    pendingConfirmResolve: null,
  };

  // DOM References
  const sidebar = document.getElementById("chatSidebar");
  const drawerOverlay = document.getElementById("chatDrawerOverlay");
  const openSidebarBtn = document.getElementById("chatOpenSidebarBtn");
  const closeSidebarBtn = document.getElementById("chatCloseSidebarBtn");

  const signInBtn = document.getElementById("googleChatSignInBtn");
  const signOutBtn = document.getElementById("chatSignOutBtn");
  const authStatusText = document.getElementById("chatAuthStatusText");
  const userPill = document.getElementById("chatUserPill");
  const projectIdLabel = document.getElementById("chatProjectIdLabel");
  const consoleConfigLink = document.getElementById("chatConsoleConfigLink");

  const diagnosticBanner = document.getElementById("chatDiagnosticBanner");
  const authView = document.getElementById("chatAuthView");
  const emptySpaceView = document.getElementById("chatEmptySpaceView");
  const messagesView = document.getElementById("chatMessagesView");
  const composerDock = document.getElementById("chatComposerDock");
  const scrollArea = document.getElementById("chatScrollArea");

  const spacesListEl = document.getElementById("chatSpacesList");
  const spaceSearchInput = document.getElementById("spaceSearchInput");
  const refreshSpacesBtn = document.getElementById("refreshSpacesBtn");
  const openCreateSpaceBtn = document.getElementById("openCreateSpaceBtn");
  const emptyCreateSpaceBtn = document.getElementById("emptyCreateSpaceBtn");
  const emptyRefreshSpacesBtn = document.getElementById("emptyRefreshSpacesBtn");

  const activeSpaceTitle = document.getElementById("activeSpaceTitle");
  const activeSpaceSubtitle = document.getElementById("activeSpaceSubtitle");
  const openMembersBtn = document.getElementById("openMembersBtn");
  const refreshMessagesBtn = document.getElementById("refreshMessagesBtn");
  const deleteSpaceBtn = document.getElementById("deleteSpaceBtn");

  const messageInput = document.getElementById("chatMessageInput");
  const sendBtn = document.getElementById("chatSendBtn");

  // Create Space Modal
  const createSpaceModal = document.getElementById("createSpaceModal");
  const closeCreateSpaceBtn = document.getElementById("closeCreateSpaceBtn");
  const cancelCreateSpaceBtn = document.getElementById("cancelCreateSpaceBtn");
  const submitCreateSpaceBtn = document.getElementById("submitCreateSpaceBtn");
  const newSpaceNameInput = document.getElementById("newSpaceNameInput");
  const newSpaceDescInput = document.getElementById("newSpaceDescInput");

  // Members Modal
  const membersModal = document.getElementById("membersModal");
  const closeMembersModalBtn = document.getElementById("closeMembersModalBtn");
  const addMemberInput = document.getElementById("addMemberInput");
  const addMemberBtn = document.getElementById("addMemberBtn");
  const membersListContainer = document.getElementById("membersListContainer");

  // Edit Message Modal
  const editMessageModal = document.getElementById("editMessageModal");
  const closeEditMessageBtn = document.getElementById("closeEditMessageBtn");
  const cancelEditMessageBtn = document.getElementById("cancelEditMessageBtn");
  const submitEditMessageBtn = document.getElementById("submitEditMessageBtn");
  const editMessageTextarea = document.getElementById("editMessageTextarea");

  // Mandatory Confirmation Modal
  const confirmModal = document.getElementById("chatConfirmModal");
  const confirmBadge = document.getElementById("chatConfirmBadge");
  const confirmTitle = document.getElementById("chatConfirmTitle");
  const confirmDesc = document.getElementById("chatConfirmDesc");
  const confirmPreview = document.getElementById("chatConfirmPreview");
  const confirmCancelBtn = document.getElementById("chatConfirmCancelBtn");
  const confirmCloseBtn = document.getElementById("chatConfirmCloseBtn");
  const confirmProceedBtn = document.getElementById("chatConfirmProceedBtn");

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, type = "info") {
    if (window.psUi && typeof window.psUi.toast === "function") {
      window.psUi.toast(msg, type);
    }
  }

  function getProjectId() {
    if (window.psFirebase && typeof window.psFirebase.getProjectId === "function") {
      return window.psFirebase.getProjectId() || "cool-ring-cg33w";
    }
    return "cool-ring-cg33w";
  }

  function getConsoleConfigUrl() {
    if (window.psFirebase && typeof window.psFirebase.getGoogleChatConfigUrl === "function") {
      return window.psFirebase.getGoogleChatConfigUrl();
    }
    return `https://console.cloud.google.com/apis/api/chat.googleapis.com/hangouts-chat?project=${encodeURIComponent(getProjectId())}`;
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function getSpaceLabel(space) {
    const display = String(space?.displayName || "").trim();
    const type = String(space?.spaceType || "SPACE").toUpperCase();
    const idPart = String(space?.name || "").replace(/^spaces\//, "") || "space";
    if (type === "DIRECT_MESSAGE") {
      return { title: display || `Direct Message (${idPart.slice(0, 8)})`, badge: "DM" };
    }
    if (type === "GROUP_CHAT") {
      return { title: display || `Group Chat (${idPart.slice(0, 8)})`, badge: "Group" };
    }
    return { title: display || `Space (${idPart.slice(0, 8)})`, badge: "Space" };
  }

  function hideDiagnostic() {
    diagnosticBanner.classList.add("hidden");
    diagnosticBanner.innerHTML = "";
  }

  function showDiagnostic(status, rawMessage) {
    const projectId = getProjectId();
    const consoleUrl = getConsoleConfigUrl();
    const msg = String(rawMessage || "").trim();
    const lower = msg.toLowerCase();

    let title = `Google Chat API Error (${status || "Network"})`;
    let detail = msg || "Unable to complete Google Chat request.";
    let showConsoleLink = false;

    if (
      status === 404 &&
      (lower.includes("chat app not found") ||
        lower.includes("configure the app") ||
        lower.includes("turn on the chat api"))
    ) {
      title = "Google Chat App Not Configured Yet (HTTP 404)";
      detail =
        msg +
        " Complete the one-time Google Chat API > Configuration form (App name, Avatar URL, Description) in Google Cloud Console for project " +
        projectId +
        ", then click Refresh.";
      showConsoleLink = true;
    } else if (status === 401) {
      title = "Google Chat Session Expired";
      detail = "Your in-memory Google OAuth access token expired. Click Sign in with Google to reconnect.";
      handleSessionReset("Session expired. Please sign in with Google again.");
    } else if (status === 403) {
      title = "Google Workspace Account or Permission Required (HTTP 403)";
      detail =
        (msg ? msg + " — " : "") +
        "Note: Google Chat API requires a Business or Enterprise Google Workspace account (consumer @gmail.com accounts are not supported).";
      showConsoleLink = true;
    }

    diagnosticBanner.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:10px;">
        <div>
          <strong style="display:block; margin-bottom:4px; color:#fecaca;">${escapeHtml(title)}</strong>
          <div>${escapeHtml(detail)}</div>
          ${
            showConsoleLink
              ? `<div style="margin-top:8px;">
                   <a href="${escapeHtml(consoleUrl)}" target="_blank" rel="noopener noreferrer">
                     Open Google Cloud Console → Google Chat API Configuration (${escapeHtml(projectId)})
                   </a>
                 </div>`
              : ""
          }
        </div>
        <button type="button" class="gchat-mini-btn" id="dismissDiagnosticBtn" aria-label="Dismiss error">✕</button>
      </div>
    `;
    diagnosticBanner.classList.remove("hidden");
    const dismiss = document.getElementById("dismissDiagnosticBtn");
    if (dismiss) dismiss.addEventListener("click", hideDiagnostic);
  }

  // Mandatory custom confirmation dialog (never uses window.confirm / window.alert)
  function requestUserConfirmation({ badge, title, description, preview, confirmLabel = "Confirm", destructive = false }) {
    return new Promise((resolve) => {
      state.pendingConfirmResolve = resolve;
      confirmBadge.textContent = badge || "Confirm Action";
      confirmTitle.textContent = title || "Confirm Google Chat Action";
      confirmDesc.textContent = description || "";
      if (preview) {
        confirmPreview.textContent = preview;
        confirmPreview.classList.remove("hidden");
      } else {
        confirmPreview.textContent = "";
        confirmPreview.classList.add("hidden");
      }
      confirmProceedBtn.textContent = confirmLabel;
      confirmProceedBtn.className = destructive ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm";
      confirmModal.classList.remove("hidden");
      confirmProceedBtn.focus();
    });
  }

  function finishConfirmation(accepted) {
    confirmModal.classList.add("hidden");
    if (typeof state.pendingConfirmResolve === "function") {
      const fn = state.pendingConfirmResolve;
      state.pendingConfirmResolve = null;
      fn(Boolean(accepted));
    }
  }

  confirmCancelBtn.addEventListener("click", () => finishConfirmation(false));
  confirmCloseBtn.addEventListener("click", () => finishConfirmation(false));
  confirmProceedBtn.addEventListener("click", () => finishConfirmation(true));
  confirmModal.addEventListener("click", (e) => {
    if (e.target === confirmModal) finishConfirmation(false);
  });

  // Google Chat API Request Helper (strictly uses in-memory OAuth access token)
  async function chatApiFetch(path, options = {}) {
    const token =
      state.accessToken ||
      (window.psFirebase && typeof window.psFirebase.getGoogleChatAccessToken === "function"
        ? window.psFirebase.getGoogleChatAccessToken()
        : null);

    if (!token) {
      handleSessionReset("Please click Sign in with Google to authorize Google Chat.");
      throw new Error("Google Chat access token not available in memory.");
    }

    const headers = Object.assign(
      { Authorization: `Bearer ${token}` },
      options.body ? { "Content-Type": "application/json" } : {},
      options.headers || {}
    );

    const res = await fetch(`${CHAT_API_BASE}${path}`, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });

    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { error: { message: text } };
      }
    }

    if (!res.ok) {
      const apiMsg = data?.error?.message || data?.message || `HTTP ${res.status}`;
      showDiagnostic(res.status, apiMsg);
      const err = new Error(apiMsg);
      err.status = res.status;
      throw err;
    }

    hideDiagnostic();
    return data;
  }

  function setDrawerOpen(open) {
    sidebar.classList.toggle("open", open);
    drawerOverlay.classList.toggle("open", open);
  }

  function handleSessionReset(reason = "") {
    state.user = null;
    state.accessToken = null;
    state.spaces = [];
    state.filteredSpaces = [];
    state.activeSpace = null;
    state.messages = [];
    state.members = [];

    if (window.psFirebase && typeof window.psFirebase.clearGoogleChatAccessToken === "function") {
      window.psFirebase.clearGoogleChatAccessToken();
    }

    userPill.classList.add("hidden");
    signOutBtn.classList.add("hidden");
    openMembersBtn.classList.add("hidden");
    refreshMessagesBtn.classList.add("hidden");
    deleteSpaceBtn.classList.add("hidden");
    openCreateSpaceBtn.disabled = true;
    refreshSpacesBtn.disabled = true;

    activeSpaceTitle.textContent = "Google Chat Workspace";
    activeSpaceSubtitle.textContent = "Connect with Google Workspace OAuth";

    authView.classList.remove("hidden");
    emptySpaceView.classList.add("hidden");
    messagesView.classList.add("hidden");
    composerDock.classList.add("hidden");

    authStatusText.textContent = reason || "";
    spacesListEl.innerHTML =
      '<div style="padding:12px 8px; font-size:0.8rem; color:var(--text-muted);">Sign in with your Google Workspace account to load spaces.</div>';
  }

  function handleAuthenticated(user, accessToken) {
    state.user = user;
    state.accessToken = accessToken;

    userPill.textContent = user.email || user.displayName || "Workspace Connected";
    userPill.classList.remove("hidden");
    signOutBtn.classList.remove("hidden");
    openCreateSpaceBtn.disabled = false;
    refreshSpacesBtn.disabled = false;

    authView.classList.add("hidden");
    if (!state.activeSpace) {
      emptySpaceView.classList.remove("hidden");
      messagesView.classList.add("hidden");
      composerDock.classList.add("hidden");
    }

    loadSpaces();
  }

  async function loadSpaces() {
    spacesListEl.innerHTML =
      '<div style="padding:12px 8px; font-size:0.82rem; color:var(--text-secondary);">Loading Google Chat spaces...</div>';
    try {
      const data = await chatApiFetch("/spaces?pageSize=100");
      state.spaces = Array.isArray(data.spaces) ? data.spaces : [];
      applySpaceFilter();
    } catch {
      spacesListEl.innerHTML =
        '<div style="padding:12px 8px; font-size:0.8rem; color:#fca5a5;">Could not load spaces. Check the notice above for setup details.</div>';
    }
  }

  function applySpaceFilter() {
    const q = String(spaceSearchInput.value || "").trim().toLowerCase();
    state.filteredSpaces = state.spaces.filter((sp) => {
      if (!q) return true;
      const lbl = getSpaceLabel(sp);
      return (
        lbl.title.toLowerCase().includes(q) ||
        String(sp.name || "").toLowerCase().includes(q) ||
        lbl.badge.toLowerCase().includes(q)
      );
    });
    renderSpacesList();
  }

  function renderSpacesList() {
    if (!state.filteredSpaces.length) {
      spacesListEl.innerHTML =
        '<div style="padding:12px 8px; font-size:0.8rem; color:var(--text-muted);">No spaces found. Create a new Google Chat space to start messaging.</div>';
      return;
    }

    spacesListEl.innerHTML = "";
    for (const sp of state.filteredSpaces) {
      const { title, badge } = getSpaceLabel(sp);
      const isActive = state.activeSpace && state.activeSpace.name === sp.name;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `gchat-space-item${isActive ? " active" : ""}`;
      btn.setAttribute("role", "listitem");
      btn.innerHTML = `
        <div style="min-width:0; flex:1;">
          <div class="gchat-space-name">${escapeHtml(title)}</div>
          <div class="gchat-space-sub">${escapeHtml(sp.name || "")}</div>
        </div>
        <span class="gchat-type-tag">${escapeHtml(badge)}</span>
      `;
      btn.addEventListener("click", () => {
        selectSpace(sp);
        setDrawerOpen(false);
      });
      spacesListEl.appendChild(btn);
    }
  }

  async function selectSpace(space) {
    state.activeSpace = space;
    const { title, badge } = getSpaceLabel(space);
    activeSpaceTitle.textContent = title;
    activeSpaceSubtitle.textContent = `${badge} · ${space.name}`;

    emptySpaceView.classList.add("hidden");
    messagesView.classList.remove("hidden");
    composerDock.classList.remove("hidden");
    openMembersBtn.classList.remove("hidden");
    refreshMessagesBtn.classList.remove("hidden");
    deleteSpaceBtn.classList.remove("hidden");

    renderSpacesList();
    await loadMessages();
  }

  async function loadMessages() {
    if (!state.activeSpace) return;
    messagesView.innerHTML =
      '<div style="text-align:center; padding:24px; color:var(--text-secondary); font-size:0.88rem;">Loading messages...</div>';
    try {
      const data = await chatApiFetch(`/${state.activeSpace.name}/messages?pageSize=50`);
      state.messages = Array.isArray(data.messages) ? data.messages : [];
      renderMessages();
    } catch {
      messagesView.innerHTML =
        '<div style="text-align:center; padding:24px; color:#fca5a5; font-size:0.88rem;">Unable to load messages for this space.</div>';
    }
  }

  function renderMessages() {
    messagesView.innerHTML = "";
    if (!state.messages.length) {
      messagesView.innerHTML =
        '<div style="text-align:center; padding:36px 16px; color:var(--text-muted); font-size:0.9rem;">No messages in this space yet. Send the first message below.</div>';
      return;
    }

    for (const msg of state.messages) {
      const card = document.createElement("article");
      card.className = "gchat-msg-card";

      const senderName =
        msg?.sender?.displayName || msg?.sender?.name || "Workspace Member";
      const timeLabel = formatTime(msg.createTime);
      const bodyText = msg.formattedText || msg.text || "(Attachment or card message)";
      const reactionSummaries = Array.isArray(msg.emojiReactionSummaries)
        ? msg.emojiReactionSummaries
        : [];

      const reactionsHtml = reactionSummaries
        .map((r) => {
          const emoji = r?.emoji?.unicode || "⭐";
          const count = r?.reactionCount || 1;
          return `<span class="gchat-reaction-chip">${escapeHtml(emoji)} ${escapeHtml(String(count))}</span>`;
        })
        .join("");

      card.innerHTML = `
        <div class="gchat-msg-head">
          <span class="gchat-msg-author">${escapeHtml(senderName)}</span>
          <span class="gchat-msg-time">${escapeHtml(timeLabel)}</span>
        </div>
        <div class="gchat-msg-text">${escapeHtml(bodyText)}</div>
        <div class="gchat-msg-footer">
          <div class="gchat-reactions">${reactionsHtml}</div>
          <div class="gchat-action-row"></div>
        </div>
      `;

      const actionsRow = card.querySelector(".gchat-action-row");
      for (const emoji of QUICK_REACTIONS) {
        const reactBtn = document.createElement("button");
        reactBtn.type = "button";
        reactBtn.className = "gchat-mini-btn";
        reactBtn.title = `React with ${emoji}`;
        reactBtn.textContent = emoji;
        reactBtn.addEventListener("click", () => handleAddReaction(msg, emoji));
        actionsRow.appendChild(reactBtn);
      }

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "gchat-mini-btn";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => openEditMessageModal(msg));
      actionsRow.appendChild(editBtn);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "gchat-mini-btn danger";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => handleDeleteMessage(msg));
      actionsRow.appendChild(delBtn);

      messagesView.appendChild(card);
    }

    scrollArea.scrollTop = scrollArea.scrollHeight;
  }

  // --- Mutating / Destructive Operations (ALL require explicit user confirmation modal first) ---

  async function handleSendMessage() {
    if (!state.activeSpace) return;
    const text = String(messageInput.value || "").trim();
    if (!text) return;

    const { title } = getSpaceLabel(state.activeSpace);
    const confirmed = await requestUserConfirmation({
      badge: "Send Message",
      title: `Send message to "${title}"?`,
      description:
        "This will post a new Google Chat message visible to members of this space.",
      preview: `Space: ${title} (${state.activeSpace.name})\n\nMessage:\n${text}`,
      confirmLabel: "Confirm & Send",
    });
    if (!confirmed) return;

    sendBtn.disabled = true;
    try {
      await chatApiFetch(`/${state.activeSpace.name}/messages`, {
        method: "POST",
        body: { text },
      });
      messageInput.value = "";
      messageInput.style.height = "auto";
      showToast("Message posted to Google Chat.", "success");
      await loadMessages();
    } catch {
      // Diagnostic banner already displayed
    } finally {
      sendBtn.disabled = false;
    }
  }

  async function handleAddReaction(msg, unicodeEmoji) {
    const confirmed = await requestUserConfirmation({
      badge: "Add Reaction",
      title: `Add ${unicodeEmoji} reaction?`,
      description: "This will add your emoji reaction to the selected Google Chat message.",
      preview: `Reaction: ${unicodeEmoji}\nMessage: ${(msg.text || "").slice(0, 140)}`,
      confirmLabel: `Confirm ${unicodeEmoji}`,
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${msg.name}/reactions`, {
        method: "POST",
        body: { emoji: { unicode: unicodeEmoji } },
      });
      showToast(`Added ${unicodeEmoji} reaction.`, "success");
      await loadMessages();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  function openEditMessageModal(msg) {
    state.editingMessage = msg;
    editMessageTextarea.value = msg.text || "";
    editMessageModal.classList.remove("hidden");
    editMessageTextarea.focus();
  }

  function closeEditMessageModal() {
    state.editingMessage = null;
    editMessageModal.classList.add("hidden");
  }

  async function handleEditMessageSubmit() {
    const msg = state.editingMessage;
    if (!msg) return;
    const updatedText = String(editMessageTextarea.value || "").trim();
    if (!updatedText) {
      showToast("Message text cannot be empty.", "error");
      return;
    }

    const confirmed = await requestUserConfirmation({
      badge: "Edit Message",
      title: "Update this Google Chat message?",
      description: "This will modify the existing message text in Google Chat.",
      preview: `Previous:\n${msg.text || ""}\n\nUpdated:\n${updatedText}`,
      confirmLabel: "Confirm Update",
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${msg.name}?updateMask=text`, {
        method: "PATCH",
        body: { text: updatedText },
      });
      closeEditMessageModal();
      showToast("Message updated.", "success");
      await loadMessages();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  async function handleDeleteMessage(msg) {
    const confirmed = await requestUserConfirmation({
      badge: "Delete Message",
      title: "Permanently delete this message?",
      description:
        "This action cannot be undone. The message will be permanently removed from Google Chat.",
      preview: msg.text || msg.name,
      confirmLabel: "Delete Message",
      destructive: true,
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${msg.name}`, { method: "DELETE" });
      showToast("Message deleted from Google Chat.", "success");
      await loadMessages();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  function openCreateSpaceModal() {
    newSpaceNameInput.value = "";
    newSpaceDescInput.value = "";
    createSpaceModal.classList.remove("hidden");
    newSpaceNameInput.focus();
  }

  function closeCreateSpaceModal() {
    createSpaceModal.classList.add("hidden");
  }

  async function handleCreateSpaceSubmit() {
    const displayName = String(newSpaceNameInput.value || "").trim();
    const description = String(newSpaceDescInput.value || "").trim();
    if (!displayName) {
      showToast("Enter a display name for the new Google Chat space.", "error");
      return;
    }

    const confirmed = await requestUserConfirmation({
      badge: "Create Space",
      title: `Create new Google Chat Space "${displayName}"?`,
      description:
        "This will create a new collaborative Space in your Google Workspace organization.",
      preview: `Space Name: ${displayName}${description ? `\nDescription: ${description}` : ""}`,
      confirmLabel: "Create Space",
    });
    if (!confirmed) return;

    const payload = {
      spaceType: "SPACE",
      displayName,
    };
    if (description) {
      payload.spaceDetails = { description };
    }

    try {
      const created = await chatApiFetch("/spaces", {
        method: "POST",
        body: payload,
      });
      closeCreateSpaceModal();
      showToast(`Created space "${displayName}".`, "success");
      await loadSpaces();
      if (created && created.name) {
        await selectSpace(created);
      }
    } catch {
      // Diagnostic banner already displayed
    }
  }

  async function handleDeleteSpace() {
    if (!state.activeSpace) return;
    const { title } = getSpaceLabel(state.activeSpace);
    const confirmed = await requestUserConfirmation({
      badge: "Delete Space",
      title: `Permanently delete "${title}"?`,
      description:
        "This destructive action permanently deletes the Google Chat space and all of its messages for everyone.",
      preview: `Target Space: ${title}\nResource: ${state.activeSpace.name}`,
      confirmLabel: "Delete Space Permanently",
      destructive: true,
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${state.activeSpace.name}`, { method: "DELETE" });
      showToast(`Deleted space "${title}".`, "success");
      state.activeSpace = null;
      openMembersBtn.classList.add("hidden");
      refreshMessagesBtn.classList.add("hidden");
      deleteSpaceBtn.classList.add("hidden");
      messagesView.classList.add("hidden");
      composerDock.classList.add("hidden");
      emptySpaceView.classList.remove("hidden");
      activeSpaceTitle.textContent = "Google Chat Workspace";
      activeSpaceSubtitle.textContent = "Select a space from the sidebar";
      await loadSpaces();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  async function openMembersModal() {
    if (!state.activeSpace) return;
    membersModal.classList.remove("hidden");
    membersListContainer.innerHTML =
      '<div style="font-size:0.84rem; color:var(--text-secondary);">Loading space members...</div>';
    try {
      const data = await chatApiFetch(`/${state.activeSpace.name}/members?pageSize=100`);
      state.members = Array.isArray(data.memberships) ? data.memberships : [];
      renderMembersList();
    } catch {
      membersListContainer.innerHTML =
        '<div style="font-size:0.84rem; color:#fca5a5;">Unable to load space members.</div>';
    }
  }

  function renderMembersList() {
    membersListContainer.innerHTML = "";
    if (!state.members.length) {
      membersListContainer.innerHTML =
        '<div style="font-size:0.84rem; color:var(--text-muted);">No members returned for this space.</div>';
      return;
    }

    for (const m of state.members) {
      const row = document.createElement("div");
      row.className = "gchat-member-row";
      const display = m?.member?.displayName || m?.member?.name || "Member";
      const role = m?.role || "ROLE_MEMBER";
      row.innerHTML = `
        <div style="min-width:0;">
          <div style="font-weight:700; font-size:0.86rem; color:#f8fafc;">${escapeHtml(display)}</div>
          <div style="font-size:0.74rem; color:var(--text-muted);">${escapeHtml(role)} · ${escapeHtml(m?.member?.name || "")}</div>
        </div>
        <button type="button" class="gchat-mini-btn danger">Remove</button>
      `;
      row.querySelector("button").addEventListener("click", () => handleRemoveMember(m));
      membersListContainer.appendChild(row);
    }
  }

  async function handleAddMember() {
    if (!state.activeSpace) return;
    const raw = String(addMemberInput.value || "").trim();
    if (!raw) {
      showToast("Enter a Workspace user email or users/{id}.", "error");
      return;
    }
    const memberResource = raw.startsWith("users/") ? raw : `users/${raw}`;
    const { title } = getSpaceLabel(state.activeSpace);

    const confirmed = await requestUserConfirmation({
      badge: "Add Member",
      title: `Add member to "${title}"?`,
      description: "This will grant the selected Google Workspace user access to this Chat space.",
      preview: `Space: ${title}\nUser: ${memberResource}`,
      confirmLabel: "Confirm & Add Member",
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${state.activeSpace.name}/members`, {
        method: "POST",
        body: {
          member: {
            name: memberResource,
            type: "HUMAN",
          },
        },
      });
      addMemberInput.value = "";
      showToast("Member added to space.", "success");
      await openMembersModal();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  async function handleRemoveMember(membership) {
    const display = membership?.member?.displayName || membership?.member?.name || "this member";
    const confirmed = await requestUserConfirmation({
      badge: "Remove Member",
      title: `Remove ${display} from space?`,
      description: "This user will lose access to this Google Chat space immediately.",
      preview: `Membership: ${membership.name}`,
      confirmLabel: "Remove Member",
      destructive: true,
    });
    if (!confirmed) return;

    try {
      await chatApiFetch(`/${membership.name}`, { method: "DELETE" });
      showToast("Member removed from space.", "success");
      await openMembersModal();
    } catch {
      // Diagnostic banner already displayed
    }
  }

  // --- Wire Up Events ---
  openSidebarBtn.addEventListener("click", () => setDrawerOpen(true));
  closeSidebarBtn.addEventListener("click", () => setDrawerOpen(false));
  drawerOverlay.addEventListener("click", () => setDrawerOpen(false));

  spaceSearchInput.addEventListener("input", applySpaceFilter);
  refreshSpacesBtn.addEventListener("click", loadSpaces);
  emptyRefreshSpacesBtn.addEventListener("click", loadSpaces);
  refreshMessagesBtn.addEventListener("click", loadMessages);

  openCreateSpaceBtn.addEventListener("click", openCreateSpaceModal);
  emptyCreateSpaceBtn.addEventListener("click", openCreateSpaceModal);
  closeCreateSpaceBtn.addEventListener("click", closeCreateSpaceModal);
  cancelCreateSpaceBtn.addEventListener("click", closeCreateSpaceModal);
  submitCreateSpaceBtn.addEventListener("click", handleCreateSpaceSubmit);

  openMembersBtn.addEventListener("click", openMembersModal);
  closeMembersModalBtn.addEventListener("click", () => membersModal.classList.add("hidden"));
  addMemberBtn.addEventListener("click", handleAddMember);

  closeEditMessageBtn.addEventListener("click", closeEditMessageModal);
  cancelEditMessageBtn.addEventListener("click", closeEditMessageModal);
  submitEditMessageBtn.addEventListener("click", handleEditMessageSubmit);

  deleteSpaceBtn.addEventListener("click", handleDeleteSpace);
  sendBtn.addEventListener("click", handleSendMessage);

  messageInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  });
  messageInput.addEventListener("input", () => {
    messageInput.style.height = "auto";
    messageInput.style.height = `${Math.min(140, messageInput.scrollHeight)}px`;
  });

  signInBtn.addEventListener("click", async () => {
    if (!window.psFirebase || typeof window.psFirebase.signInGoogleChat !== "function") {
      showDiagnostic(500, "Firebase Google Chat auth module is not loaded.");
      return;
    }
    hideDiagnostic();
    signInBtn.disabled = true;
    authStatusText.textContent = "Opening Google Workspace sign-in popup...";
    try {
      const { user, accessToken } = await window.psFirebase.signInGoogleChat();
      authStatusText.textContent = "";
      handleAuthenticated(user, accessToken);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Google Sign-In failed.";
      authStatusText.textContent = msg;
    } finally {
      signInBtn.disabled = false;
    }
  });

  signOutBtn.addEventListener("click", async () => {
    try {
      if (window.psFirebase && typeof window.psFirebase.signOutGoogleChat === "function") {
        await window.psFirebase.signOutGoogleChat();
      }
    } finally {
      handleSessionReset("Signed out of Google Chat.");
      showToast("Signed out of Google Chat.", "info");
    }
  });

  // Initialize dynamic Console Config URL & Language Switcher + Firebase Auth Listener
  const pid = getProjectId();
  if (projectIdLabel) projectIdLabel.textContent = pid;
  if (consoleConfigLink) consoleConfigLink.href = getConsoleConfigUrl();

  if (window.psI18n && typeof window.psI18n.initLanguageSelector === "function") {
    window.psI18n.initLanguageSelector("chatLangSelect", "ps_chat_lang");
  }

  if (window.psFirebase && typeof window.psFirebase.initGoogleChatAuth === "function") {
    window.psFirebase.initGoogleChatAuth(
      (user, accessToken) => handleAuthenticated(user, accessToken),
      (reason) => handleSessionReset(reason)
    );
  } else {
    handleSessionReset("Click Sign in with Google to connect your Google Workspace Chat account.");
  }
})();

(function () {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }

  const ADMIN_TOKEN_KEY = "ps_owner_vault_token";
  let adminToken = sessionStorage.getItem(ADMIN_TOKEN_KEY) || "";
  let overviewData = null;
  let activeSheet = "all";
  let activeRoleFilter = "all";
  let activeKycStatusFilter = "all";
  let activeKycRoleFilter = "all";
  let activeDateFrom = "";
  let activeDateTo = "";
  let currentAdminRole = "owner";
  let currentAdminEmail = "";
  let ownerTotpEnabled = false;
  let ownerTotpRequired = false;
  let ownerTotpDecryptError = false;
  let teamMembersCount = 0;
  let pendingSupportPayload = null;
  let canClaimFirstRunPasscode = false;
  let proofBlobUrls = [];
  let lastOverviewLoadedAt = 0;

  function clearProofBlobUrls() {
    proofBlobUrls.forEach((u) => {
      try {
        URL.revokeObjectURL(u);
      } catch {}
    });
    proofBlobUrls = [];
  }

  async function fetchAuthenticatedProofBlobUrl(proofUrl) {
    const res = await fetch(proofUrl, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    if (!res.ok) throw new Error("Unable to load KYC photo proof.");
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    proofBlobUrls.push(objUrl);
    return objUrl;
  }

  async function openProofLightbox(proofUrl, title, meta) {
    try {
      const modal = document.getElementById("proofLightboxModal");
      const img = document.getElementById("proofLightboxImg");
      const titleEl = document.getElementById("proofLightboxTitle");
      const metaEl = document.getElementById("proofLightboxMeta");
      if (!modal || !img) return;
      if (titleEl) titleEl.textContent = title || "KYC Photo Proof";
      if (metaEl) metaEl.textContent = meta || "";
      img.src = "";
      modal.classList.remove("hidden");
      const blobUrl = await fetchAuthenticatedProofBlobUrl(proofUrl);
      img.src = blobUrl;
    } catch (err) {
      window.psToast(err.message || "Unable to open photo proof.", "error");
    }
  }

  function authHeaders() {
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${adminToken}`,
    };
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.detail || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function closeMobileDrawer() {
    document.getElementById("workspaceSidebar")?.classList.remove("open");
    document.getElementById("drawerOverlay")?.classList.remove("open");
  }

  function switchView(viewId) {
    document.querySelectorAll(".admin-view").forEach((el) => el.classList.add("hidden"));
    document.getElementById(viewId)?.classList.remove("hidden");
    document.querySelectorAll(".sidebar-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewId);
    });
    closeMobileDrawer();
    if (adminToken && Date.now() - lastOverviewLoadedAt > 4000) {
      loadOverview();
    }
  }

  async function downloadSignedKycDoc(downloadUrl, fallbackName) {
    try {
      const res = await fetch(downloadUrl, { credentials: "same-origin" });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || "Signed download link expired. Re-open KYC details to refresh.");
      }
      const blob = await res.blob();
      const disp = res.headers.get("Content-Disposition") || "";
      const m = disp.match(/filename="?([^";]+)"?/i);
      const filename = m?.[1] || fallbackName || "kyc-document";
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 1500);
      window.psToast("Authorised document download logged & started.", "success");
    } catch (err) {
      window.psToast(err.message || "Unable to download KYC document.", "error");
    }
  }

  function renderKycHistoryTimeline(history) {
    const items = Array.isArray(history) ? history : [];
    if (!items.length) {
      return `<p style="font-size:0.81rem; color:var(--text-muted);">No KYC history entries recorded yet.</p>`;
    }
    return `<div class="kyc-timeline">${items
      .map((h) => {
        const ev = String(h.event || h.status || "update").toLowerCase();
        const ts = String(h.at || "").replace("T", " ").slice(0, 19);
        const evLabel = ev.replace(/_/g, " ").toUpperCase();
        return `
        <div class="kyc-timeline-item ${window.escapeHtml(ev)}">
          <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
            <strong>${window.escapeHtml(evLabel)}${h.status ? ` · ${window.escapeHtml(h.status)}` : ""}</strong>
            <span class="mono" style="font-size:0.73rem; color:var(--text-muted);">${window.escapeHtml(ts)} UTC</span>
          </div>
          <div style="font-size:0.77rem; color:var(--text-secondary); margin-top:2px;">
            Actor: <span class="mono">${window.escapeHtml(h.actor || "system")}</span>
            ${h.doc_type ? ` · Doc: <span class="mono">${window.escapeHtml(String(h.doc_type).toUpperCase())}</span>` : ""}
            ${h.masked_number ? ` · ID: <span class="mono">${window.escapeHtml(h.masked_number)}</span>` : ""}
          </div>
          ${h.note ? `<div style="margin-top:4px; color:var(--text-primary);">${window.escapeHtml(h.note)}</div>` : ""}
        </div>`;
      })
      .join("")}</div>`;
  }

  async function openKycDetailsModal(userId) {
    const modal = document.getElementById("kycDetailsModal");
    const body = document.getElementById("kycDetailsBody");
    const titleEl = document.getElementById("kycDetailsTitle");
    const subEl = document.getElementById("kycDetailsSub");
    if (!modal || !body) return;
    if (titleEl) titleEl.textContent = "Complete KYC Details";
    if (subEl) subEl.textContent = `Loading record for User #${userId}...`;
    body.innerHTML = `<p style="color:var(--text-secondary);">Fetching authorised KYC details and generating short-lived signed viewing links...</p>`;
    modal.classList.remove("hidden");

    try {
      const d = await apiFetch(`/api/admin/kyc/${userId}/details`, { headers: authHeaders() });
      const roleLabel = d.role === "shopkeeper" ? "Merchant" : "Student";
      const displayName = d.business_name ? `${d.business_name} (${d.full_name})` : d.full_name;
      const statusCls =
        d.status === "verified"
          ? "verified"
          : d.status === "pending"
            ? "pending"
            : d.status === "resubmission_requested"
              ? "resubmission_requested"
              : "rejected";
      if (titleEl) titleEl.textContent = displayName || `User #${d.user_id}`;
      if (subEl) {
        subEl.textContent = `User #${d.user_id} · ${roleLabel} · Signed document links expire in ${d.signed_link_ttl_seconds || 120}s · View audit-logged`;
      }

      const isOwner = currentAdminRole === "owner";
      const fmtTs = (v) => (v ? `${String(v).replace("T", " ").slice(0, 19)} UTC` : "—");
      const docCardHtml = (label, hasDoc, links, fname) => {
        if (d.can_view_docs === false) {
          return `<div class="kyc-doc-card">
            <div class="kyc-detail-label">${window.escapeHtml(label)}</div>
            <div style="height:150px; display:flex; align-items:center; justify-content:center; text-align:center; padding:12px; border:1px dashed var(--amber); border-radius:8px; color:var(--amber); font-size:0.78rem;">Restricted: requires <span class="mono" style="margin-left:4px;">kyc:view_docs</span> permission</div>
          </div>`;
        }
        if (!hasDoc || !links) {
          return `<div class="kyc-doc-card">
            <div class="kyc-detail-label">${window.escapeHtml(label)}</div>
            <div style="height:150px; display:flex; align-items:center; justify-content:center; border:1px dashed var(--border-subtle); border-radius:8px; color:var(--text-muted); font-size:0.8rem;">Not submitted</div>
          </div>`;
        }
        return `<div class="kyc-doc-card">
          <div class="kyc-detail-label">${window.escapeHtml(label)}</div>
          <img class="kyc-doc-preview kyc-modal-img" src="${window.escapeHtml(links.view_url)}" data-view-url="${window.escapeHtml(links.view_url)}" data-title="${window.escapeHtml(displayName + " · " + label)}" data-meta="${window.escapeHtml("Doc: " + String(d.doc_type || "").toUpperCase() + " · Masked: " + (d.masked_number || "N/A"))}" alt="${window.escapeHtml(label)}" />
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-outline btn-sm kyc-modal-zoom-btn" data-view-url="${window.escapeHtml(links.view_url)}" data-title="${window.escapeHtml(displayName + " · " + label)}" data-meta="${window.escapeHtml("Masked ID: " + (d.masked_number || "N/A"))}">View Full</button>
            <button type="button" class="btn btn-indigo btn-sm kyc-modal-dl-btn" data-dl-url="${window.escapeHtml(links.download_url)}" data-dl-name="${window.escapeHtml(fname)}">Download (Audited)</button>
          </div>
        </div>`;
      };

      const merchantFields =
        d.role === "shopkeeper"
          ? `<div class="kyc-detail-field"><div class="kyc-detail-label">Business Name</div><div class="kyc-detail-val">${window.escapeHtml(d.business_name || "—")}</div></div>
             <div class="kyc-detail-field"><div class="kyc-detail-label">Business Reg Type</div><div class="kyc-detail-val mono">${window.escapeHtml((d.business_reg_type || "—").toUpperCase())}</div></div>
             <div class="kyc-detail-field"><div class="kyc-detail-label">Business Reg Number</div><div class="kyc-detail-val mono">${window.escapeHtml(d.business_reg_number || "—")}</div></div>`
          : `<div class="kyc-detail-field"><div class="kyc-detail-label">Date of Birth</div><div class="kyc-detail-val mono">${window.escapeHtml(d.dob || "Not collected")}</div></div>`;

      body.innerHTML = `
        <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
          <span class="status-label brand">${window.escapeHtml(roleLabel)}</span>
          <span class="status-label ${statusCls}">${window.escapeHtml(String(d.status || "").replace(/_/g, " "))}</span>
          ${d.kyc_verified ? `<span class="status-label verified">Verified Shield Active</span>` : ""}
          ${isOwner ? `<button type="button" class="btn btn-indigo btn-sm" id="kycModalViewAsCustomerBtn" style="margin-left:auto;">VIEW AS CUSTOMER</button>` : ""}
        </div>

        <div class="kyc-detail-grid">
          <div class="kyc-detail-field"><div class="kyc-detail-label">${d.role === "shopkeeper" ? "Owner Full Name" : "Full Legal Name"}</div><div class="kyc-detail-val">${window.escapeHtml(d.full_name || "—")}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Registered Email</div><div class="kyc-detail-val mono">${window.escapeHtml(d.email || "—")}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Registered Mobile</div><div class="kyc-detail-val mono">${window.escapeHtml(d.phone || "—")}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Address / Location</div><div class="kyc-detail-val">${window.escapeHtml(d.address || "—")}</div></div>
          ${merchantFields}
          <div class="kyc-detail-field"><div class="kyc-detail-label">Profile Photo</div><div class="kyc-detail-val" style="color:var(--text-muted);">Not submitted</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">ID Document Type</div><div class="kyc-detail-val mono">${window.escapeHtml(String(d.doc_type || "not_submitted").replace(/_/g, " ").toUpperCase())}</div></div>
          <div class="kyc-detail-field">
            <div class="kyc-detail-label">ID Number (Masked by Default)</div>
            <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
              <span id="kycModalIdNumberVal" class="kyc-detail-val mono" style="color:var(--emerald);">${window.escapeHtml(d.masked_number || "N/A")}</span>
              ${isOwner ? `<input id="kycModalRevealPassword" type="password" placeholder="Owner password" autocomplete="current-password" style="width:130px; padding:4px 8px; font-size:0.74rem;" /><button type="button" class="btn btn-outline btn-sm" id="kycModalRevealIdBtn" style="padding:3px 8px; font-size:0.72rem;">Reveal Full ID (Audited)</button>` : ""}
            </div>
          </div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Provider Reference</div><div class="kyc-detail-val mono">${window.escapeHtml(d.provider_ref || "N/A")}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Submitted At</div><div class="kyc-detail-val mono">${window.escapeHtml(fmtTs(d.submitted_at))}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Verified At</div><div class="kyc-detail-val mono">${window.escapeHtml(fmtTs(d.verified_at))}</div></div>
          <div class="kyc-detail-field"><div class="kyc-detail-label">Last Reviewed By</div><div class="kyc-detail-val mono">${window.escapeHtml(d.reviewed_by || "—")}</div></div>
        </div>

        <div id="kycModalRevealNotice" class="notice notice-amber hidden" style="font-size:0.8rem;"></div>

        ${d.review_note ? `<div class="notice"><strong>Latest Review / Rejection Note (${window.escapeHtml(d.reviewed_by || "Admin")}):</strong> ${window.escapeHtml(d.review_note)}</div>` : ""}

        <div>
          <h4 style="font-size:0.95rem; margin-bottom:8px;">Private Identity &amp; Business Documents (Short-Lived Signed Links)</h4>
          <div class="kyc-docs-grid">
            ${docCardHtml("Front-Side ID Photo", d.has_front_photo, d.front_photo, `kyc_${d.user_id}_front.jpg`)}
            ${docCardHtml("Back-Side ID Photo", d.has_back_photo, d.back_photo, `kyc_${d.user_id}_back.jpg`)}
            ${docCardHtml("Business Proof Document", d.has_business_proof, d.business_proof, `kyc_${d.user_id}_business.jpg`)}
          </div>
        </div>

        <div>
          <h4 style="font-size:0.95rem; margin-bottom:8px;">Verification &amp; Resubmission History</h4>
          <div id="kycModalHistoryWrap">${renderKycHistoryTimeline(d.history)}</div>
        </div>

        <div style="border-top:1px solid var(--border-subtle); padding-top:14px; display:flex; flex-direction:column; gap:10px;">
          <div class="form-group" style="margin-bottom:0;">
            <label for="kycModalNoteInput">Internal Review Note / Rejection or Resubmission Reason</label>
            <input id="kycModalNoteInput" type="text" placeholder="Enter note (saved to history &amp; audit log)..." maxlength="300" />
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
            <button type="button" class="btn btn-outline btn-sm" id="kycModalSaveNoteBtn">Save Internal Note</button>
            <button type="button" class="btn btn-emerald btn-sm kyc-modal-decision-btn" data-decision="approved">Approve KYC</button>
            <button type="button" class="btn btn-call btn-sm kyc-modal-decision-btn" data-decision="resubmission_requested">Request Resubmission</button>
            <button type="button" class="btn btn-danger btn-sm kyc-modal-decision-btn" data-decision="rejected">Reject KYC</button>
          </div>
        </div>
      `;

      body.querySelectorAll(".kyc-modal-img, .kyc-modal-zoom-btn").forEach((el) => {
        el.addEventListener("click", () => {
          const url = el.dataset.viewUrl;
          if (!url) return;
          const lb = document.getElementById("proofLightboxModal");
          const img = document.getElementById("proofLightboxImg");
          const t = document.getElementById("proofLightboxTitle");
          const m = document.getElementById("proofLightboxMeta");
          if (t) t.textContent = el.dataset.title || "KYC Photo Proof";
          if (m) m.textContent = el.dataset.meta || "";
          if (img) img.src = url;
          lb?.classList.remove("hidden");
        });
      });

      body.querySelectorAll(".kyc-modal-dl-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          downloadSignedKycDoc(btn.dataset.dlUrl, btn.dataset.dlName);
        });
      });

      document.getElementById("kycModalViewAsCustomerBtn")?.addEventListener("click", () => {
        modal.classList.add("hidden");
        openSupportReauthModal({ user_id: d.user_id }, displayName);
      });

      document.getElementById("kycModalRevealIdBtn")?.addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        const admin_password = (document.getElementById("kycModalRevealPassword")?.value || "").trim();
        if (!admin_password) {
          window.psToast("Enter your Primary Owner password to reveal the full ID number.", "warning");
          return;
        }
        const reason = (document.getElementById("kycModalNoteInput")?.value || "").trim() || "Authorized KYC compliance review";
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/kyc/${d.user_id}/reveal-id`, {
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({ reason, admin_password }),
          });
          if (document.getElementById("kycModalRevealPassword")) {
            document.getElementById("kycModalRevealPassword").value = "";
          }
          const valEl = document.getElementById("kycModalIdNumberVal");
          const noticeEl = document.getElementById("kycModalRevealNotice");
          if (resp.available && resp.full_number && valEl) {
            valEl.textContent = resp.full_number;
          }
          if (noticeEl) {
            noticeEl.textContent = resp.message || "Reveal request audit-logged.";
            noticeEl.classList.remove("hidden");
          }
          window.psToast(resp.message || "ID reveal logged.", resp.available ? "warning" : "info");
        } catch (err) {
          window.psToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });

      document.getElementById("kycModalSaveNoteBtn")?.addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        const note = (document.getElementById("kycModalNoteInput")?.value || "").trim();
        if (!note) {
          window.psToast("Enter an internal review note first.", "warning");
          return;
        }
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/kyc/${d.user_id}/note`, {
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({ note }),
          });
          document.getElementById("kycModalNoteInput").value = "";
          const wrap = document.getElementById("kycModalHistoryWrap");
          if (wrap) wrap.innerHTML = renderKycHistoryTimeline(resp.history);
          window.psToast(resp.message || "Internal review note saved.", "success");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
        } finally {
          btn.disabled = false;
        }
      });

      body.querySelectorAll(".kyc-modal-decision-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const decision = btn.dataset.decision;
          const note = (document.getElementById("kycModalNoteInput")?.value || "").trim();
          btn.disabled = true;
          try {
            const resp = await apiFetch(`/api/admin/kyc/${d.user_id}/decision`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ decision, note }),
            });
            window.psToast(resp.message, decision === "approved" ? "success" : "warning");
            modal.classList.add("hidden");
            await loadOverview();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      body.innerHTML = `<div class="notice notice-danger">${window.escapeHtml(err.message || "Unable to load KYC details.")}</div>`;
    }
  }

  function openSupportReauthModal(payload, label) {
    pendingSupportPayload = payload;
    const modal = document.getElementById("supportReauthModal");
    const meta = document.getElementById("supportReauthMeta");
    const pwdEl = document.getElementById("supportAdminPasswordInput");
    const totpGroup = document.getElementById("supportAdminTotpGroup");
    const totpEl = document.getElementById("supportAdminTotpInput");
    const reasonEl = document.getElementById("supportReasonInput");
    if (!modal) return;
    if (meta) {
      meta.textContent = label
        ? `Target customer: ${label}`
        : `Target query: ${payload?.query || "Selected account"}`;
    }
    if (pwdEl) pwdEl.value = "";
    if (totpEl) totpEl.value = "";
    if (reasonEl && !reasonEl.value) reasonEl.value = "Customer support troubleshooting";
    if (totpGroup) totpGroup.classList.toggle("hidden", !ownerTotpEnabled);
    modal.classList.remove("hidden");
    setTimeout(() => pwdEl?.focus(), 60);
  }

  function closeSupportReauthModal() {
    document.getElementById("supportReauthModal")?.classList.add("hidden");
    const pwdEl = document.getElementById("supportAdminPasswordInput");
    if (pwdEl) pwdEl.value = "";
    pendingSupportPayload = null;
  }

  async function impersonateUser(payload, label) {
    openSupportReauthModal(payload, label);
  }

  async function submitSupportSessionStart() {
    if (!pendingSupportPayload) return;
    const admin_password = document.getElementById("supportAdminPasswordInput")?.value || "";
    const totp_code = (document.getElementById("supportAdminTotpInput")?.value || "").trim();
    const reason = (document.getElementById("supportReasonInput")?.value || "").trim() || "Customer support troubleshooting";
    if (!admin_password) {
      window.psToast("Re-enter your primary owner password to start a support session.", "warning");
      return;
    }
    const confirmBtn = document.getElementById("confirmSupportReauthBtn");
    const matchesBox = document.getElementById("adminQuickEnterMatches");
    if (matchesBox) {
      matchesBox.classList.add("hidden");
      matchesBox.innerHTML = "";
    }
    if (confirmBtn) confirmBtn.disabled = true;
    try {
      const resp = await apiFetch("/api/admin/support-sessions/start", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          ...pendingSupportPayload,
          admin_password,
          totp_code,
          reason,
        }),
      });
      closeSupportReauthModal();
      const label =
        resp.role === "shopkeeper"
          ? resp.user?.business_name || resp.user?.name || "Merchant"
          : resp.user?.name || "Student";
      window.psToast(`Opening read-only ${resp.role === "shopkeeper" ? "Merchant" : "Student"} view for ${label}...`, "success");
      if (resp.portal_url) {
        window.location.assign(resp.portal_url);
      }
    } catch (err) {
      if (err.status === 409 && Array.isArray(err.data?.matches) && err.data.matches.length && matchesBox) {
        closeSupportReauthModal();
        matchesBox.classList.remove("hidden");
        matchesBox.innerHTML =
          `<div style="font-size:0.82rem; font-weight:700; color:var(--amber);">Multiple accounts matched. Tap the exact account to view:</div>` +
          err.data.matches
            .map(
              (m) => `
              <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; padding:10px 12px; border:1px solid var(--border-subtle); border-radius:10px; background:var(--bg-canvas-alt); flex-wrap:wrap;">
                <div>
                  <strong>${window.escapeHtml(m.role === "shopkeeper" && m.business_name ? `${m.business_name} (${m.name})` : m.name)}</strong>
                  <span class="status-label brand" style="margin-left:6px;">${m.role === "shopkeeper" ? "Merchant" : "Student"}</span>
                  <div class="mono" style="font-size:0.76rem; color:var(--text-secondary); margin-top:2px;">ID #${m.id} · ${window.escapeHtml(m.phone)} · ${window.escapeHtml(m.location || "")}</div>
                </div>
                <button type="button" class="btn btn-indigo btn-sm pick-impersonate-match-btn" data-user-id="${m.id}" data-label="${window.escapeHtml(m.business_name || m.name)}">
                  VIEW AS CUSTOMER
                </button>
              </div>`
            )
            .join("");
        matchesBox.querySelectorAll(".pick-impersonate-match-btn").forEach((btn) => {
          btn.addEventListener("click", () => {
            openSupportReauthModal({ user_id: Number(btn.dataset.userId) }, btn.dataset.label);
          });
        });
        window.psToast(err.message, "warning");
        return;
      }
      window.psToast(err.message || "Unable to start support session.", "error");
    } finally {
      if (confirmBtn) confirmBtn.disabled = false;
    }
  }

  function showAuthGate() {
    document.getElementById("adminAuthSection").classList.remove("hidden");
    document.getElementById("adminDashboardSection").classList.add("hidden");
    document.getElementById("adminLogoutBtn").classList.add("hidden");
    document.getElementById("refreshOverviewBtn").classList.add("hidden");
    document.getElementById("adminOwnerBadge").classList.add("hidden");
    document.getElementById("mobileMenuBtn").classList.add("hidden");
  }

  function applyRoleVisibility() {
    const isOwner = currentAdminRole === "owner";
    document.querySelectorAll(".owner-only-el").forEach((el) => {
      el.classList.toggle("hidden", !isOwner);
    });
  }

  function showDashboard(ownerEmail, role) {
    document.getElementById("adminAuthSection").classList.add("hidden");
    document.getElementById("adminDashboardSection").classList.remove("hidden");
    document.getElementById("adminLogoutBtn").classList.remove("hidden");
    document.getElementById("refreshOverviewBtn").classList.remove("hidden");
    document.getElementById("mobileMenuBtn").classList.remove("hidden");
    if (role) currentAdminRole = role;
    if (ownerEmail) currentAdminEmail = ownerEmail;
    applyRoleVisibility();
    const badge = document.getElementById("adminOwnerBadge");
    if (badge) {
      const roleLabels = {
        owner: "Primary Owner",
        admin: "Operations Admin",
        kyc_reviewer: "KYC Reviewer",
        support: "Support",
        finance: "Finance",
        team: "Admin Team",
      };
      const roleTag = roleLabels[currentAdminRole] || currentAdminRole || "Admin";
      badge.textContent = `${ownerEmail || currentAdminEmail || "Verified"} · ${roleTag}`;
      badge.classList.remove("hidden");
    }
  }

  async function loadAuthStatus() {
    const errNotice = document.getElementById("adminAuthErrorNotice");
    if (errNotice) {
      errNotice.classList.add("hidden");
      errNotice.textContent = "";
    }
    try {
      const status = await apiFetch("/api/admin/auth-status");
      const emailHintEl = document.getElementById("ownerEmailHint");
      const phoneHintEl = document.getElementById("ownerPhoneHint");
      const totpLabelEl = document.getElementById("adminTotpLabel");
      const totpInputEl = document.getElementById("adminTotpInput");
      if (emailHintEl) emailHintEl.textContent = status.owner_hint || "owner@***";
      if (phoneHintEl) {
        phoneHintEl.textContent = status.owner_phone_hint || "Not configured (ADMIN_OWNER_PHONE required)";
      }
      teamMembersCount = Number(status.team_members_count || 0);
      ownerTotpRequired = Boolean(status.owner_totp_configured || status.owner_totp_required || status.admin_strict_mode);
      ownerTotpDecryptError = Boolean(status.owner_totp_decrypt_error);
      canClaimFirstRunPasscode = Boolean(status.can_claim_first_run_passcode && !status.admin_strict_mode);

      if (totpLabelEl) {
        totpLabelEl.textContent = ownerTotpRequired
          ? "Owner 2FA Authenticator Code (6-Digit TOTP) *"
          : "Owner 2FA Authenticator Code (6-Digit TOTP)";
      }
      if (totpInputEl) {
        totpInputEl.required = ownerTotpRequired && teamMembersCount === 0;
        totpInputEl.placeholder = ownerTotpRequired
          ? "Enter 6-digit code from Google Authenticator / Authy"
          : "6-digit code from Google Authenticator / Authy (if enabled)";
      }

      if (ownerTotpDecryptError && errNotice) {
        errNotice.textContent =
          "Owner 2FA is enabled, but the saved Authenticator secret cannot be decrypted. Restore the original ENCRYPTION_KEY or set ADMIN_OWNER_TOTP_SECRET in server environment variables.";
        errNotice.classList.remove("hidden");
      }

      if (canClaimFirstRunPasscode) {
        document.getElementById("passcodeModeEyebrow").textContent = "First-Run 3-Credential Setup";
        document.getElementById("passcodeModeTitle").textContent = "Set Admin Email, Phone & Password";
        document.getElementById("passcodeModeDesc").textContent =
          "First-time local setup: bind your authorized Owner Email, 10-digit Admin Phone Number, and a strong Password (min 12 chars with letters & numbers).";
        document.getElementById("adminPasscodeSubmitBtn").textContent =
          "Lock Admin Credentials & Unlock";
      } else if (ownerTotpRequired) {
        document.getElementById("passcodeModeEyebrow").textContent = "Strict 4-Credential Admin Gate";
        document.getElementById("passcodeModeTitle").textContent = "Sign In with Admin Email, Phone, Password & 2FA";
        document.getElementById("passcodeModeDesc").textContent = status.owner_phone_configured
          ? "Enter your authorized Admin Email, 10-digit Admin Phone Number, Private Password, and 6-digit Authenticator (2FA) Code."
          : "Set ADMIN_OWNER_PHONE and ADMIN_OWNER_TOTP_SECRET in environment variables before unlocking.";
        document.getElementById("adminPasscodeSubmitBtn").textContent =
          "Verify & Unlock Admin Panel";
      } else {
        document.getElementById("passcodeModeEyebrow").textContent = "Strict 3-Credential Admin Gate";
        document.getElementById("passcodeModeTitle").textContent = "Sign In with Admin Email, Phone & Password";
        document.getElementById("passcodeModeDesc").textContent = status.owner_phone_configured
          ? "Enter your authorized Admin Email, 10-digit Admin Phone Number, and Private Password to enter."
          : "Enter your authorized Admin Email, your 10-digit Admin Phone Number, and your Private Password.";
        document.getElementById("adminPasscodeSubmitBtn").textContent =
          "Verify & Unlock Admin Panel";
      }
    } catch {
      canClaimFirstRunPasscode = false;
      ownerTotpRequired = true;
    }
  }

  // --- BUILD ALL 6 INDIVIDUAL SPREADSHEETS FOR STACKED ONE-BY-ONE VIEW ---
  function buildAllSheetConfigs() {
    if (!overviewData) return [];

    return [
      {
        key: "users",
        number: "Sheet 1",
        heading: "All Registered Users (Students & Merchants)",
        subtitle: "Every student and business registration, terms consent, Auto-Pay mandate, KYC status, wallet balance, and annual membership.",
        columns: [
          "ID",
          "Role",
          "Name / Business",
          "Phone",
          "Email",
          "Location",
          "UPI ID",
          "KYC Doc",
          "Photo Proof",
          "KYC Status",
          "Terms",
          "Auto-Pay",
          "Plan / Days",
          "Wallet (₹)",
          "Monthly UPI (₹)",
          "Status",
          "Created (UTC)",
        ],
        rows: (overviewData.users || []).map((u) => [
          u.id,
          u.role === "shopkeeper" ? "Merchant" : "Student",
          u.business_name ? `${u.name} (${u.business_name})` : u.name,
          u.phone,
          u.email || "—",
          u.location || "—",
          u.upi_id || "—",
          u.kyc_selected_doc_type || "—",
          u.has_photo_proof && u.photo_proof_url
            ? {
                proofUrl: u.photo_proof_url,
                title: `${u.name} · ${String(u.kyc_selected_doc_type || "ID").toUpperCase()}`,
                meta: `Masked ID: ${u.kyc_masked_number || "N/A"} · Phone: ${u.phone}`,
              }
            : "None",
          u.kyc_status,
          u.terms_accepted ? "Accepted" : "No",
          u.autopay_enabled ? `ON (${u.autopay_upi_id || u.autopay_mandate_id || "Active"})` : "OFF",
          `${u.subscription_plan} · ${u.subscription_status} (${u.subscription_days_remaining}d)`,
          `₹${Number(u.wallet_balance || 0).toFixed(0)}`,
          `₹${Number(u.upi_outgoing_monthly_volume || 0).toFixed(0)}`,
          u.account_suspended ? "SUSPENDED" : "ACTIVE",
          u.created_at,
        ]),
      },
      {
        key: "kyc",
        number: "Sheet 2",
        heading: "KYC Verification Submissions & Photo Proofs",
        subtitle: "Masked government ID numbers (last 4 digits only), photo proofs, provider refs, and admin approvals.",
        columns: [
          "User ID",
          "Name",
          "Role",
          "Phone",
          "Chosen ID",
          "Masked ID (Last 4)",
          "Photo Proof",
          "Provider Ref",
          "Status",
          "Reviewed By",
          "Note",
          "Submitted",
        ],
        rows: (overviewData.kyc_queue || []).map((k) => [
          k.user_id,
          k.business_name ? `${k.user_name} (${k.business_name})` : k.user_name,
          k.role === "shopkeeper" ? "Merchant" : "Student",
          k.phone,
          String(k.doc_type || "").toUpperCase(),
          k.masked_number || "—",
          k.has_photo_proof && k.photo_proof_url
            ? {
                proofUrl: k.photo_proof_url,
                title: `${k.user_name} · ${String(k.doc_type || "ID").toUpperCase()}`,
                meta: `Masked ID: ${k.masked_number || "N/A"} · Ref: ${k.provider_ref || "N/A"}`,
              }
            : "None",
          k.provider_ref || "—",
          k.status,
          k.reviewed_by || "—",
          k.review_note || "—",
          k.submitted_at || "—",
        ]),
      },
      {
        key: "money",
        number: "Sheet 3",
        heading: "Money Transfers, Subscriptions & UPI Ledger",
        subtitle: "Every immutable credit, debit, student/merchant UPI transfer, ₹100/yr membership, and UTR reference.",
        columns: [
          "Tx ID",
          "Tx Ref",
          "User / Business",
          "Role",
          "Type",
          "Description",
          "Amount (₹)",
          "UPI Handle",
          "12-Digit UTR",
          "Gateway Order",
          "Status",
          "Timestamp (UTC)",
        ],
        rows: (overviewData.money_transfers || []).map((t) => [
          t.id,
          t.tx_ref,
          t.user_name,
          t.role === "shopkeeper" ? "Merchant" : "Student",
          t.tx_type.toUpperCase(),
          t.title,
          `${t.tx_type === "credit" ? "+" : "-"}₹${Number(t.amount || 0).toFixed(2)}`,
          t.upi_handle || "—",
          t.utr_number || "—",
          t.gateway_order_id || "—",
          t.status,
          t.created_at,
        ]),
      },
      {
        key: "shifts",
        number: "Sheet 4",
        heading: "Posted Shifts & Vacancies",
        subtitle: "All offline and online vacancies posted by merchants, assigned students, pay amounts, and statuses.",
        columns: [
          "Shift ID",
          "Merchant",
          "Title",
          "Mode",
          "Location",
          "Pay (₹)",
          "Date",
          "Assigned Student",
          "Applicants",
          "Status",
          "Created (UTC)",
        ],
        rows: (overviewData.shifts || []).map((s) => [
          `#${s.id}`,
          s.merchant_name,
          s.title,
          s.job_mode,
          s.location,
          `₹${Number(s.pay_amount || 0).toFixed(0)}`,
          s.shift_date,
          s.assigned_student_name || "Unassigned",
          s.applicant_count,
          s.status,
          s.created_at,
        ]),
      },
      {
        key: "reports",
        number: "Sheet 5",
        heading: "Work Progress Reports",
        subtitle: "Student milestone submissions, completion percentages, logged hours, and merchant approvals.",
        columns: [
          "Report ID",
          "Shift",
          "Student",
          "Merchant",
          "Milestone",
          "Progress %",
          "Hours",
          "Status",
          "Submitted (UTC)",
        ],
        rows: (overviewData.work_reports || []).map((r) => [
          `#${r.id}`,
          r.shift_title,
          r.student_name,
          r.merchant_name,
          r.milestone_title,
          `${r.progress_percent}%`,
          `${r.hours_logged}h`,
          r.status,
          r.created_at,
        ]),
      },
      {
        key: "free_passes",
        number: "Sheet 6",
        heading: "Admin Free Registration Allowlist & Test Overrides",
        subtitle: "Phone/email allowlists created strictly inside the Admin Panel for automatic ₹0 signups.",
        columns: [
          "Pass ID",
          "Admin Ref",
          "Target Role",
          "Phone Allowlist",
          "Email Allowlist",
          "Uses",
          "Status",
          "Note",
          "Created By",
          "Created (UTC)",
        ],
        rows: (overviewData.free_passes || []).map((p) => [
          `#${p.id}`,
          p.code,
          p.role,
          p.target_phone || "Any",
          p.target_email || "Any",
          `${p.used_count} / ${p.max_uses}`,
          p.active ? "ACTIVE" : "REVOKED",
          p.note || "—",
          p.created_by,
          p.created_at,
        ]),
      },
    ];
  }

  function renderSnapshotBanner() {
    const el = document.getElementById("snapshotSavedMeta");
    if (!el || !overviewData) return;
    const snap = overviewData.latest_spreadsheet_snapshot;
    if (!snap || !snap.saved_at) {
      el.classList.add("hidden");
      return;
    }
    const filesText = Array.isArray(snap.files)
      ? snap.files.map((f) => `${f.filename} (${f.rows} rows)`).join(" · ")
      : "";
    el.classList.remove("hidden");
    el.innerHTML = `<strong>Last Saved Snapshot (${window.escapeHtml(
      snap.saved_at
    )} UTC):</strong> Stored permanently in <span class="mono">data/master_spreadsheets/archives/</span> — ${window.escapeHtml(
      filesText
    )}`;
  }

  function renderSavedSnapshots() {
    if (!overviewData) return;
    const tbody = document.getElementById("savedSnapshotsTableBody");
    const badge = document.getElementById("savedSnapshotsCountBadge");
    const snaps = overviewData.saved_snapshots || [];
    if (badge) badge.textContent = `${snaps.length} saved permanently`;
    if (!tbody) return;
    if (!snaps.length) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:16px; color:var(--text-muted);">No saved archive snapshots yet. Pick a date range (or All Dates) above and click "Save Permanent Snapshot" to archive data for anytime downloads.</td></tr>`;
      return;
    }
    tbody.innerHTML = snaps
      .map((sn) => {
        const rangeText =
          sn.from_date || sn.to_date
            ? `${sn.from_date || "Start"} → ${sn.to_date || "Today"}`
            : "All Dates";
        return `
        <tr>
          <td><strong>${window.escapeHtml(sn.label)}</strong></td>
          <td class="mono">${window.escapeHtml(rangeText)}</td>
          <td class="mono">${window.escapeHtml(String(sn.saved_at || "").replace("T", " ").slice(0, 19))}</td>
          <td class="mono">${window.escapeHtml(sn.saved_by || "Owner")}</td>
          <td class="mono">${Number(sn.total_rows || 0)} rows</td>
          <td>
            <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
              <select class="input snapshot-sheet-select" data-snap-id="${window.escapeHtml(sn.id)}" style="padding:4px 8px; font-size:0.78rem; width:auto;">
                <option value="all">Full Master (All 6)</option>
                <option value="users">1. All Users</option>
                <option value="kyc">2. KYC &amp; Proofs</option>
                <option value="money">3. Money Ledger</option>
                <option value="shifts">4. Posted Shifts</option>
                <option value="reports">5. Progress Reports</option>
                <option value="free_passes">6. Free Reg Allowlist</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm download-snapshot-btn" data-snap-id="${window.escapeHtml(sn.id)}">
                Download CSV
              </button>
            </div>
          </td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".download-snapshot-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const snapId = btn.dataset.snapId;
        const sel = tbody.querySelector(`.snapshot-sheet-select[data-snap-id="${snapId}"]`);
        const sheet = sel ? sel.value : "all";
        downloadSnapshotFile(snapId, sheet);
      });
    });
  }

  function renderTeamAccess() {
    if (!overviewData) return;
    const tbody = document.getElementById("teamMembersTableBody");
    const addCard = document.getElementById("addTeamMemberCard");
    const readOnlyNotice = document.getElementById("teamReadOnlyNotice");
    const sideCount = document.getElementById("sidebarTeamCount");
    const members = overviewData.team_members || [];
    const activeMembers = members.filter((m) => m.active);
    const isOwner = currentAdminRole === "owner";

    if (sideCount) sideCount.textContent = String(1 + activeMembers.length);
    if (addCard) addCard.classList.toggle("hidden", !isOwner);
    if (readOnlyNotice) readOnlyNotice.classList.toggle("hidden", isOwner);
    if (!tbody) return;

    const ownerRow = `
      <tr>
        <td><strong>Primary Owner</strong></td>
        <td class="mono">${window.escapeHtml(
          isOwner && currentAdminEmail ? currentAdminEmail : "Authorized Primary Owner"
        )}</td>
        <td class="mono">Locked</td>
        <td><span class="status-label verified">PRIMARY OWNER</span></td>
        <td>Email + Phone + Password</td>
        <td class="mono">System</td>
        <td class="mono">Permanent</td>
        <td><span style="font-size:0.76rem; color:var(--text-muted);">Protected</span></td>
      </tr>`;

    const memberRows = members
      .map(
        (m) => `
      <tr>
        <td><strong>${window.escapeHtml(m.name)}</strong></td>
        <td class="mono">${window.escapeHtml(m.email)}</td>
        <td class="mono">${window.escapeHtml(m.phone || "Not Set")}</td>
        <td><span class="status-label brand">${window.escapeHtml(String(m.role || "team").replace(/_/g, " ").toUpperCase())}</span>${
          Array.isArray(m.permissions) && m.permissions.length
            ? `<div style="font-size:0.7rem; color:var(--text-muted); margin-top:2px;">+${window.escapeHtml(m.permissions.join(", "))}</div>`
            : ""
        }</td>
        <td>Email + Phone + Password</td>
        <td class="mono">${window.escapeHtml(m.added_by || "Owner")}</td>
        <td class="mono">${window.escapeHtml(String(m.added_at || "").replace("T", " ").slice(0, 19))}</td>
        <td>
          ${
            isOwner
              ? `<button type="button" class="btn btn-danger btn-sm revoke-team-btn" data-email="${window.escapeHtml(
                  m.email
                )}">Revoke</button>`
              : `<span style="font-size:0.76rem; color:var(--text-muted);">Owner Only</span>`
          }
        </td>
      </tr>`
      )
      .join("");

    tbody.innerHTML = ownerRow + memberRows;

    tbody.querySelectorAll(".revoke-team-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const email = btn.dataset.email;
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/team/${encodeURIComponent(email)}`, {
            method: "DELETE",
            headers: authHeaders(),
          });
          window.psToast(resp.message, "warning");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
          btn.disabled = false;
        }
      });
    });
  }

  // --- STACKED SPREADSHEETS RENDERER (ALL 6 ONE-BY-ONE UNDER HEADINGS) ---
  function renderMasterSpreadsheet() {
    if (!overviewData) return;
    renderSnapshotBanner();
    const container = document.getElementById("stackedSpreadsheetsContainer");
    if (!container) return;

    const query = (document.getElementById("sheetSearchInput")?.value || "").trim().toLowerCase();
    const allSheets = buildAllSheetConfigs();
    const visibleSheets =
      activeSheet === "all" ? allSheets : allSheets.filter((s) => s.key === activeSheet);

    const cellSearchText = (cell) =>
      cell && typeof cell === "object" && cell.proofUrl ? "uploaded photo proof" : String(cell ?? "");

    container.innerHTML = visibleSheets
      .map((sheet) => {
        const filtered = query
          ? sheet.rows.filter((r) =>
              r.some((cell) => cellSearchText(cell).toLowerCase().includes(query))
            )
          : sheet.rows;

        const headHtml = `<tr>${sheet.columns
          .map((c) => `<th>${window.escapeHtml(c)}</th>`)
          .join("")}</tr>`;

        const bodyHtml = !filtered.length
          ? `<tr><td colspan="${sheet.columns.length}" style="text-align:center; padding:18px; color:var(--text-muted);">No matching records in ${window.escapeHtml(
              sheet.heading
            )}.</td></tr>`
          : filtered
              .map(
                (row) =>
                  `<tr>${row
                    .map((cell, idx) => {
                      if (cell && typeof cell === "object" && cell.proofUrl) {
                        return `<td><button type="button" class="btn btn-outline btn-sm sheet-view-proof-btn" data-proof-url="${window.escapeHtml(
                          cell.proofUrl
                        )}" data-proof-title="${window.escapeHtml(
                          cell.title
                        )}" data-proof-meta="${window.escapeHtml(cell.meta)}">View Photo</button></td>`;
                      }
                      const isMono =
                        idx === 0 ||
                        String(cell).startsWith("₹") ||
                        String(cell).startsWith("+₹") ||
                        String(cell).startsWith("-₹") ||
                        String(cell).startsWith("PS-") ||
                        String(cell).includes("@");
                      return `<td class="${isMono ? "mono" : ""}">${window.escapeHtml(cell)}</td>`;
                    })
                    .join("")}</tr>`
              )
              .join("");

        return `
        <section class="sheet-stack-section" data-sheet-section="${window.escapeHtml(sheet.key)}">
          <div class="sheet-stack-header">
            <div>
              <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                <span class="eyebrow eyebrow-amber">${window.escapeHtml(sheet.number)}</span>
                <h3 style="font-size:1.12rem;">${window.escapeHtml(sheet.heading)}</h3>
                <span class="sheet-count-badge">${filtered.length} / ${sheet.rows.length} rows</span>
              </div>
              <p style="font-size:0.8rem; color:var(--text-muted); margin-top:3px;">${window.escapeHtml(
                sheet.subtitle
              )}</p>
            </div>
            <button type="button" class="btn btn-outline btn-sm download-single-sheet-btn" data-sheet-key="${window.escapeHtml(
              sheet.key
            )}">
              Download ${window.escapeHtml(sheet.number)} (.csv)
            </button>
          </div>
          <div class="sheet-table-wrap" style="max-height:360px; overflow-y:auto;">
            <table class="sheet-table">
              <thead>${headHtml}</thead>
              <tbody>${bodyHtml}</tbody>
            </table>
          </div>
        </section>`;
      })
      .join("");

    container.querySelectorAll(".download-single-sheet-btn").forEach((btn) => {
      btn.addEventListener("click", () => downloadCsv(btn.dataset.sheetKey));
    });

    container.querySelectorAll(".sheet-view-proof-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        openProofLightbox(btn.dataset.proofUrl, btn.dataset.proofTitle, btn.dataset.proofMeta);
      });
    });
  }

  // --- FREE REGISTRATION TEST MODE & PHONE/EMAIL ALLOWLIST RENDERER ---
  function renderFreeRegistrationPanel() {
    if (!overviewData) return;
    const tm = overviewData.test_mode || {
      free_registration_test_mode: false,
    };
    const enabled = Boolean(tm.free_registration_test_mode);

    const statusBadge = document.getElementById("freeTestModeStatusBadge");
    const sideBadge = document.getElementById("sidebarTestModeBadge");
    const toggleBtn = document.getElementById("toggleFreeTestModeBtn");

    if (statusBadge) {
      statusBadge.textContent = enabled
        ? "ACTIVE · ₹0 Free Registration ON"
        : "OFF · Standard ₹100/yr Checkout";
      statusBadge.className = `status-label ${enabled ? "verified" : ""}`;
    }
    if (sideBadge) {
      sideBadge.textContent = enabled ? "FREE ON" : "";
    }
    if (toggleBtn) {
      toggleBtn.textContent = enabled
        ? "Disable Free Registration Test Mode"
        : "Enable Free Registration Test Mode (₹0)";
      toggleBtn.className = enabled ? "btn btn-danger" : "btn btn-primary";
    }

    const tbody = document.getElementById("freePassesTableBody");
    if (!tbody) return;
    const passes = overviewData.free_passes || [];
    if (!passes.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:18px; color:var(--text-muted);">No allowlist rules created yet. Add a phone number or email above so that person gets ₹0 registration automatically without any code box on the Student App.</td></tr>`;
      return;
    }

    tbody.innerHTML = passes
      .map((p) => {
        const allowlist =
          [p.target_phone ? `Phone: ${p.target_phone}` : "", p.target_email ? `Email: ${p.target_email}` : ""]
            .filter(Boolean)
            .join(" · ") || "—";
        return `
        <tr>
          <td class="mono" style="font-weight:700; color:var(--emerald);">${window.escapeHtml(p.code)}</td>
          <td>${window.escapeHtml(p.role)}</td>
          <td class="mono">${window.escapeHtml(allowlist)}</td>
          <td class="mono">${p.used_count} / ${p.max_uses}</td>
          <td><span class="status-label ${p.active ? "verified" : "blocked"}">${
          p.active ? "ACTIVE" : "REVOKED"
        }</span></td>
          <td>${window.escapeHtml(p.note || "—")}</td>
          <td>
            ${
              p.active
                ? `<button type="button" class="btn btn-danger btn-sm revoke-pass-btn" data-pass-id="${p.id}">Revoke</button>`
                : `<span style="color:var(--text-muted); font-size:0.75rem;">Revoked</span>`
            }
          </td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".revoke-pass-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/free-passes/${btn.dataset.passId}/revoke`, {
            method: "POST",
            headers: authHeaders(),
          });
          window.psToast(resp.message, "warning");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
          btn.disabled = false;
        }
      });
    });
  }

  // --- KYC APPROVAL QUEUE RENDERER (Search + Filter + Full Details Modal) ---
  function renderKycQueue() {
    if (!overviewData) return;
    clearProofBlobUrls();
    const listEl = document.getElementById("kycQueueList");
    const q = (document.getElementById("kycSearchInput")?.value || "").trim().toLowerCase();
    const roleFilter = activeKycRoleFilter || "all";
    const statusFilter = activeKycStatusFilter || "all";

    const items = (overviewData.kyc_queue || []).filter((k) => {
      if (roleFilter !== "all" && k.role !== roleFilter) return false;
      if (statusFilter !== "all" && k.status !== statusFilter) return false;
      if (!q) return true;
      return (
        String(k.user_id || "").includes(q) ||
        String(k.user_name || "").toLowerCase().includes(q) ||
        String(k.business_name || "").toLowerCase().includes(q) ||
        String(k.phone || "").toLowerCase().includes(q) ||
        String(k.email || "").toLowerCase().includes(q) ||
        String(k.masked_number || "").toLowerCase().includes(q)
      );
    });

    if (!items.length) {
      listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No matching KYC submissions for the selected filter.</p></div>`;
      return;
    }

    listEl.innerHTML = items
      .map((k) => {
        const statusCls =
          k.status === "verified"
            ? "verified"
            : k.status === "pending"
              ? "pending"
              : k.status === "resubmission_requested"
                ? "resubmission_requested"
                : "rejected";
        const contactHtml = window.psCallWhatsappButtonsHtml(
          k.phone,
          "",
          `Hello ${k.user_name}, this is PocketShift Verification Admin regarding your ${k.doc_type} KYC submission.`
        );
        const proofTitle = `${k.user_name} · ${String(k.doc_type || "ID").replace(/_/g, " ").toUpperCase()}`;
        const proofMeta = `Masked ID: ${k.masked_number || "N/A"} · Ref: ${k.provider_ref || "N/A"}`;
        const extraDocsBtns = [];
        if (k.has_back_photo_proof && k.back_photo_proof_url) {
          extraDocsBtns.push(
            `<button type="button" class="btn btn-outline btn-sm kyc-zoom-proof-btn" data-proof-url="${window.escapeHtml(
              k.back_photo_proof_url
            )}" data-proof-title="${window.escapeHtml(proofTitle + " (Back Side)")}" data-proof-meta="${window.escapeHtml(
              proofMeta
            )}">Back Photo</button>`
          );
        }
        if (k.has_business_proof && k.business_proof_url) {
          extraDocsBtns.push(
            `<button type="button" class="btn btn-outline btn-sm kyc-zoom-proof-btn" data-proof-url="${window.escapeHtml(
              k.business_proof_url
            )}" data-proof-title="${window.escapeHtml(proofTitle + " (Business Proof)")}" data-proof-meta="${window.escapeHtml(
              (k.business_reg_type ? k.business_reg_type.toUpperCase() + " " : "") + (k.business_reg_number || proofMeta)
            )}">Business Proof</button>`
          );
        }
        const photoProofBlock =
          k.has_photo_proof && k.photo_proof_url
            ? `<div style="display:flex; align-items:center; gap:12px;">
                <img class="admin-proof-thumb kyc-proof-thumb-el" data-proof-url="${window.escapeHtml(
                  k.photo_proof_url
                )}" data-proof-title="${window.escapeHtml(proofTitle + " (Front Side)")}" data-proof-meta="${window.escapeHtml(
                proofMeta
              )}" alt="Uploaded KYC front photo proof for ${window.escapeHtml(k.user_name)}" />
                <div>
                  <div class="kpi-label">Uploaded Photo Proof</div>
                  <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:4px;">
                    <button type="button" class="btn btn-outline btn-sm kyc-zoom-proof-btn" data-proof-url="${window.escapeHtml(
                      k.photo_proof_url
                    )}" data-proof-title="${window.escapeHtml(proofTitle + " (Front Side)")}" data-proof-meta="${window.escapeHtml(
                proofMeta
              )}">Front Photo</button>
                    ${extraDocsBtns.join("")}
                  </div>
                </div>
              </div>`
            : `<div>
                <div class="kpi-label">Uploaded Photo Proof</div>
                <span style="font-size:0.8rem; color:var(--text-muted);">No photo uploaded</span>
              </div>`;

        return `
        <article class="item-card">
          <div class="item-header">
            <div>
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <h4 style="font-size:1.06rem;">${window.escapeHtml(k.user_name)}</h4>
                <span class="mono" style="font-size:0.75rem; color:var(--text-muted);">#${k.user_id}</span>
                <span class="status-label brand">${k.role === "shopkeeper" ? "Merchant" : "Student"}</span>
                <span class="status-label ${statusCls}">${window.escapeHtml(String(k.status || "").replace(/_/g, " "))}</span>
                ${k.kyc_history_count ? `<span class="mono" style="font-size:0.72rem; color:var(--text-muted);">${k.kyc_history_count} events</span>` : ""}
              </div>
              <div style="font-size:0.82rem; color:var(--text-secondary); margin-top:4px;">
                ${k.business_name ? `${window.escapeHtml(k.business_name)} · ` : ""}${k.dob ? `DOB: <span class="mono">${window.escapeHtml(k.dob)}</span> · ` : ""}${k.business_reg_number ? `Biz Reg: <span class="mono">${window.escapeHtml((k.business_reg_type || "REG").toUpperCase())} ${window.escapeHtml(k.business_reg_number)}</span> · ` : ""}Phone: <strong class="mono">${window.escapeHtml(k.phone)}</strong>${k.email ? ` · ${window.escapeHtml(k.email)}` : ""}
              </div>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
              <button type="button" class="btn btn-indigo btn-sm kyc-open-details-btn" data-user-id="${k.user_id}">View Full KYC</button>
              ${contactHtml}
            </div>
          </div>

          <div class="grid-4" style="background:var(--bg-canvas-alt); border:1px solid var(--border-subtle); border-radius:10px; padding:12px 14px; align-items:center;">
            <div>
              <div class="kpi-label">Chosen Government ID</div>
              <div class="mono" style="font-weight:700; font-size:0.9rem;">${window.escapeHtml(
                String(k.doc_type || "").replace(/_/g, " ").toUpperCase()
              )}</div>
            </div>
            <div>
              <div class="kpi-label">Masked ID (Last 4 Digits)</div>
              <div class="mono" style="font-weight:800; font-size:0.95rem; color:var(--emerald);">${window.escapeHtml(
                k.masked_number || "N/A"
              )}</div>
            </div>
            <div>
              <div class="kpi-label">Submitted / Ref</div>
              <div class="mono" style="font-size:0.78rem;">${window.escapeHtml(k.submitted_at ? String(k.submitted_at).replace("T", " ").slice(0, 16) : "—")}</div>
              <div class="mono" style="font-size:0.74rem; color:var(--text-muted);">${window.escapeHtml(k.provider_ref || "N/A")}</div>
            </div>
            ${photoProofBlock}
          </div>

          ${
            k.review_note
              ? `<div class="notice"><strong>Last Review Note (${window.escapeHtml(
                  k.reviewed_by || "Admin"
                )}):</strong> ${window.escapeHtml(k.review_note)}</div>`
              : ""
          }

          <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center; border-top:1px solid var(--border-subtle); padding-top:12px;">
            <input type="text" id="kycNote_${k.user_id}" placeholder="Optional review note or resubmission reason..." style="flex:1; min-width:200px;" />
            <button type="button" class="btn btn-emerald btn-sm kyc-decision-btn" data-user-id="${k.user_id}" data-decision="approved">
              Approve KYC
            </button>
            <button type="button" class="btn btn-call btn-sm kyc-decision-btn" data-user-id="${k.user_id}" data-decision="resubmission_requested">
              Request Resubmission
            </button>
            <button type="button" class="btn btn-danger btn-sm kyc-decision-btn" data-user-id="${k.user_id}" data-decision="rejected">
              Reject KYC
            </button>
          </div>
        </article>`;
      })
      .join("");

    listEl.querySelectorAll(".kyc-open-details-btn").forEach((btn) => {
      btn.addEventListener("click", () => openKycDetailsModal(Number(btn.dataset.userId)));
    });

    listEl.querySelectorAll(".kyc-proof-thumb-el").forEach(async (imgEl) => {
      const url = imgEl.dataset.proofUrl;
      if (!url) return;
      try {
        imgEl.src = await fetchAuthenticatedProofBlobUrl(url);
      } catch {
        imgEl.alt = "Photo unavailable";
      }
      imgEl.addEventListener("click", () => {
        openProofLightbox(url, imgEl.dataset.proofTitle, imgEl.dataset.proofMeta);
      });
    });

    listEl.querySelectorAll(".kyc-zoom-proof-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        openProofLightbox(btn.dataset.proofUrl, btn.dataset.proofTitle, btn.dataset.proofMeta);
      });
    });

    listEl.querySelectorAll(".kyc-decision-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const userId = btn.dataset.userId;
        const decision = btn.dataset.decision;
        const note = (document.getElementById(`kycNote_${userId}`)?.value || "").trim();
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/kyc/${userId}/decision`, {
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({ decision, note }),
          });
          window.psToast(resp.message, decision === "approved" ? "success" : "warning");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
          btn.disabled = false;
        }
      });
    });
  }

  // --- USERS CONTROL RENDERER (7 Filter Modes + Last Login + View as Customer) ---
  function renderUsersControl() {
    if (!overviewData) return;
    const listEl = document.getElementById("usersControlList");
    const q = (document.getElementById("userControlSearch")?.value || "").trim().toLowerCase();
    const users = (overviewData.users || []).filter((u) => {
      if (activeRoleFilter === "student" && u.role !== "student") return false;
      if (activeRoleFilter === "shopkeeper" && u.role !== "shopkeeper") return false;
      if (activeRoleFilter === "verified" && !(u.kyc_verified && u.kyc_status === "verified")) return false;
      if (activeRoleFilter === "pending_kyc" && u.kyc_status !== "pending") return false;
      if (activeRoleFilter === "rejected_kyc" && !["rejected", "resubmission_requested"].includes(u.kyc_status)) return false;
      if (activeRoleFilter === "suspended" && !u.account_suspended && !u.permanently_banned) return false;
      if (!q) return true;
      return (
        String(u.id || "").includes(q) ||
        String(u.name || "").toLowerCase().includes(q) ||
        String(u.business_name || "").toLowerCase().includes(q) ||
        String(u.phone || "").toLowerCase().includes(q) ||
        String(u.email || "").toLowerCase().includes(q)
      );
    });

    if (!users.length) {
      listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No matching accounts for this filter.</p></div>`;
      return;
    }

    listEl.innerHTML = users
      .map((u) => {
        const vBadge = window.psVerifiedBadgeHtml(Boolean(u.kyc_verified), { label: "Verified" });
        const contactHtml = window.psCallWhatsappButtonsHtml(
          u.phone,
          "",
          `Hello ${u.name}, this is PocketShift Support.`
        );
        const isOwner = currentAdminRole === "owner";
        const displayName = u.business_name ? `${u.business_name} (${u.name})` : u.name;
        const regDate = u.created_at_iso ? String(u.created_at_iso).slice(0, 10) : String(u.created_at || "").slice(0, 10) || "—";
        const lastLogin = u.last_login_at ? String(u.last_login_at).replace("T", " ").slice(0, 16) + " UTC" : "Never / Pre-tracking";
        const grantFreeBtn = isOwner
          ? `<button type="button" class="btn btn-primary btn-sm grant-free-btn" data-user-id="${u.id}">Grant Free 365d Pass</button>`
          : "";
        const impersonateBtn = isOwner
          ? `<button type="button" class="btn btn-indigo btn-sm impersonate-user-btn" data-user-id="${u.id}" data-label="${window.escapeHtml(displayName)}">VIEW AS CUSTOMER</button>`
          : "";
        const kycStatusCls =
          u.kyc_status === "verified"
            ? "verified"
            : u.kyc_status === "pending"
              ? "pending"
              : u.kyc_status === "resubmission_requested"
                ? "resubmission_requested"
                : u.kyc_status === "rejected"
                  ? "rejected"
                  : "";
        return `
        <article class="item-card">
          <div class="item-header">
            <div>
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <span class="mono" style="font-size:0.78rem; color:var(--text-muted);">#${u.id}</span>
                <strong>${window.escapeHtml(u.name)}</strong>
                ${u.business_name ? `<span style="color:var(--text-secondary); font-size:0.84rem;">(${window.escapeHtml(u.business_name)})</span>` : ""}
                <span class="status-label brand">${u.role === "shopkeeper" ? "Merchant" : "Student"}</span>
                ${vBadge}
                <span class="status-label ${kycStatusCls}">KYC: ${window.escapeHtml(String(u.kyc_status || "not_submitted").replace(/_/g, " "))}</span>
                ${u.subscription_waived_by_admin ? `<span class="status-label verified">Admin ₹0 Free Pass</span>` : ""}
                ${u.account_suspended ? `<span class="status-label blocked">Suspended</span>` : `<span class="status-label active">Active</span>`}
              </div>
              <div class="item-meta-line" style="margin-top:6px;">
                <span class="mono">${window.escapeHtml(u.email || "No email")}</span>
                <span class="mono">${window.escapeHtml(u.phone)}</span>
                <span>Joined: <strong class="mono">${window.escapeHtml(regDate)}</strong></span>
                <span>Last login: <strong class="mono">${window.escapeHtml(lastLogin)}</strong></span>
                <span>Wallet: <strong class="mono">₹${Number(u.wallet_balance || 0).toFixed(0)}</strong></span>
                <span>Plan: <strong>${window.escapeHtml(u.subscription_status)}</strong></span>
              </div>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
              ${impersonateBtn}
              <button type="button" class="btn btn-outline btn-sm user-view-kyc-btn" data-user-id="${u.id}">View KYC</button>
              ${contactHtml}
              ${grantFreeBtn}
              <button type="button" class="btn ${u.account_suspended ? "btn-emerald" : "btn-danger"} btn-sm toggle-suspend-btn" data-user-id="${u.id}">
                ${u.account_suspended ? "Reactivate" : "Suspend"}
              </button>
            </div>
          </div>
        </article>`;
      })
      .join("");

    listEl.querySelectorAll(".impersonate-user-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        openSupportReauthModal({ user_id: Number(btn.dataset.userId) }, btn.dataset.label);
      });
    });

    listEl.querySelectorAll(".user-view-kyc-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        openKycDetailsModal(Number(btn.dataset.userId));
      });
    });

    listEl.querySelectorAll(".grant-free-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/users/${btn.dataset.userId}/grant-free-pass`, {
            method: "POST",
            headers: authHeaders(),
          });
          window.psToast(resp.message, "success");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
          btn.disabled = false;
        }
      });
    });

    listEl.querySelectorAll(".toggle-suspend-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const resp = await apiFetch(`/api/admin/users/${btn.dataset.userId}/toggle-status`, {
            method: "POST",
            headers: authHeaders(),
          });
          window.psToast(resp.message, "info");
          await loadOverview();
        } catch (err) {
          window.psToast(err.message, "error");
          btn.disabled = false;
        }
      });
    });
  }

  function updateDateRangeBadge() {
    const badge = document.getElementById("activeDateRangeBadge");
    if (!badge) return;
    if (activeDateFrom || activeDateTo) {
      badge.textContent = `Showing: ${activeDateFrom || "Start"} → ${activeDateTo || "Today"}`;
      badge.className = "status-label pending";
    } else {
      badge.textContent = "Showing: All Dates";
      badge.className = "status-label verified";
    }
  }

  function buildDateQueryString() {
    const params = new URLSearchParams();
    if (activeDateFrom) params.set("from", activeDateFrom);
    if (activeDateTo) params.set("to", activeDateTo);
    const qs = params.toString();
    return qs ? `?${qs}` : "";
  }

  async function autoSyncFirestoreIfSignedIn() {
    if (!overviewData || !window.psFirebase || !window.psFirebase.getCurrentUser()) return;
    try {
      await window.psFirebase.syncOverviewToFirestore(overviewData);
      await updateCloudStatusBanner();
    } catch {}
  }

  // --- OVERVIEW LOADER & FIRESTORE SYNC ---
  async function loadOverview(autoSync = false, options = {}) {
    const throwOnError = Boolean(options && options.throwOnError);
    const errBanner = document.getElementById("adminOverviewErrorBanner");
    const errText = document.getElementById("adminOverviewErrorText");
    if (errBanner) errBanner.classList.add("hidden");

    try {
      const data = await apiFetch(`/api/admin/overview${buildDateQueryString()}`, {
        headers: authHeaders(),
      });
      if (!data || typeof data !== "object" || !data.summary || typeof data.summary !== "object") {
        const shapeErr = new Error("Invalid Admin Panel overview response.");
        shapeErr.status = 401;
        throw shapeErr;
      }
      overviewData = data;
      lastOverviewLoadedAt = Date.now();
      if (data.admin_role) currentAdminRole = data.admin_role;
      if (data.admin_email) currentAdminEmail = data.admin_email;
      const badge = document.getElementById("adminOwnerBadge");
      if (badge && currentAdminEmail) {
        badge.textContent = `${currentAdminEmail} · ${
          currentAdminRole === "team" ? "Admin Team" : "Primary Owner"
        }`;
      }

      const s = data.summary || {};

      document.getElementById("kpiTotalUsers").textContent = String(s.total_users || 0);
      document.getElementById("kpiUserSplit").textContent = `${s.total_students || 0} Students · ${
        s.total_merchants || 0
      } Merchants`;
      document.getElementById("kpiPendingKyc").textContent = String(s.pending_kyc_count || 0);
      document.getElementById("kpiVerifiedKyc").textContent = `${s.verified_kyc_count || 0} Verified Shield active`;
      document.getElementById("kpiMoneyVol").textContent = `₹${Number(
        s.total_money_volume_inr || 0
      ).toFixed(0)}`;
      document.getElementById("kpiTxCount").textContent = `${s.total_transactions || 0} immutable ledger entries`;
      document.getElementById("kpiShiftsCount").textContent = String(s.total_shifts || 0);
      document.getElementById("kpiFreePasses").textContent = `${s.free_admin_passes || 0} Free Accounts · ${
        s.active_free_voucher_passes || 0
      } Rules`;

      document.getElementById("sidebarPendingKyc").textContent = String(s.pending_kyc_count || 0);
      document.getElementById("sidebarTotalUsers").textContent = String(s.total_users || 0);

      const badgePendingPay = document.getElementById("sidebarPendingPayments");
      if (badgePendingPay) badgePendingPay.textContent = String(s.pending_payments_count || 0);
      const badgeOpenSafety = document.getElementById("sidebarOpenSafety");
      if (badgeOpenSafety) badgeOpenSafety.textContent = String(s.open_safety_reports || 0);
      const totpBadge = document.getElementById("ownerTotpStatusBadge");
      ownerTotpEnabled = Boolean(data.owner_totp_enabled);
      if (totpBadge) {
        totpBadge.textContent = ownerTotpEnabled ? "2FA ENABLED" : "Not Enabled";
        totpBadge.className = `status-label ${ownerTotpEnabled ? "verified" : "pending"}`;
      }
      applyRoleVisibility();
      updateDateRangeBadge();
      renderSavedSnapshots();
      renderMasterSpreadsheet();
      renderFreeRegistrationPanel();
      renderKycQueue();
      renderUsersControl();
      renderTeamAccess();
      await Promise.all([
        loadPendingPayments(),
        loadSafetyReports(),
        currentAdminRole === "owner" ? loadAuditLogs() : Promise.resolve(),
        currentAdminRole === "owner" ? loadSupportSessions() : Promise.resolve(),
      ]);
      updateCloudStatusBanner();
      if (autoSync) {
        await autoSyncFirestoreIfSignedIn();
      }
      return data;
    } catch (err) {
      const msg = err?.message || "Failed to fetch live Admin Panel data.";
      const isAuthErr =
        err?.status === 401 ||
        err?.status === 403 ||
        msg.toLowerCase().includes("session") ||
        msg.toLowerCase().includes("auth") ||
        msg.toLowerCase().includes("unauthorized");
      if (isAuthErr) {
        sessionStorage.removeItem(ADMIN_TOKEN_KEY);
        adminToken = "";
        overviewData = null;
        showAuthGate();
      } else {
        if (errBanner && errText) {
          errText.textContent = `Unable to fetch live database records: ${msg}`;
          errBanner.classList.remove("hidden");
        }
        const stackEl = document.getElementById("stackedSpreadsheetsContainer");
        if (stackEl && !overviewData) {
          stackEl.innerHTML = `<div class="panel"><p style="color:var(--danger); margin-bottom:10px;">Could not load master spreadsheets: ${window.escapeHtml(msg)}</p><button type="button" class="btn btn-primary btn-sm" id="inlineRetryOverviewBtn">Retry Fetch</button></div>`;
          document.getElementById("inlineRetryOverviewBtn")?.addEventListener("click", () => loadOverview());
        }
      }
      window.psToast(msg, "error");
      if (throwOnError) throw err;
      return null;
    }
  }

  // --- PENDING MANUAL UTR PAYMENTS QUEUE ---
  async function loadPendingPayments() {
    const listEl = document.getElementById("pendingPaymentsList");
    if (!listEl || !adminToken) return;
    try {
      const data = await apiFetch("/api/admin/payments/pending", { headers: authHeaders() });
      const items = data.pending_payments || data.orders || [];
      const sideBadge = document.getElementById("sidebarPendingPayments");
      if (sideBadge) sideBadge.textContent = String(items.length);
      if (!items.length) {
        listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No pending UTR payments right now. Submitted manual UPI payments appear here for approval.</p></div>`;
        return;
      }
      listEl.innerHTML = items
        .map((p) => {
          const submittedAt = String(p.submitted_at || p.created_at || "").replace("T", " ").slice(0, 19);
          const roleVal = p.user_role || p.role || "student";
          const phoneVal = p.user_phone || p.phone || "—";
          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <h4 style="font-size:1.05rem;">${window.escapeHtml(p.user_name || "User")}</h4>
                  <span class="status-label brand">${roleVal === "shopkeeper" ? "Merchant" : "Student"}</span>
                  <span class="status-label pending">pending_review</span>
                </div>
                <div style="font-size:0.83rem; color:var(--text-secondary); margin-top:4px;">
                  Phone: <strong class="mono">${window.escapeHtml(phoneVal)}</strong>
                  · Purpose: <strong>${window.escapeHtml(p.purpose || "subscription")}</strong>
                  · Submitted: <span class="mono">${window.escapeHtml(submittedAt)} UTC</span>
                </div>
              </div>
              <div class="mono" style="font-size:1.3rem; font-weight:800; color:var(--emerald);">₹${Number(p.amount || 0).toFixed(0)}</div>
            </div>
            <div class="grid-3" style="background:var(--bg-canvas-alt); border:1px solid var(--border-subtle); border-radius:10px; padding:10px 14px; margin:10px 0;">
              <div>
                <div class="kpi-label">12-Digit UTR Number</div>
                <div class="mono" style="font-weight:800; color:var(--brand-primary); font-size:0.96rem;">${window.escapeHtml(p.utr_number || "—")}</div>
              </div>
              <div>
                <div class="kpi-label">Order ID</div>
                <div class="mono" style="font-size:0.84rem;">${window.escapeHtml(p.order_id)}</div>
              </div>
              <div>
                <div class="kpi-label">UPI App / Sender</div>
                <div class="mono" style="font-size:0.84rem;">${window.escapeHtml(p.upi_app || "UPI")} ${p.sender_upi_id ? `· ${window.escapeHtml(p.sender_upi_id)}` : ""}</div>
              </div>
            </div>
            <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
              <input type="text" id="payReviewNote_${window.escapeHtml(p.order_id)}" placeholder="Optional verification note or rejection reason" style="flex:1; min-width:210px;" />
              <button type="button" class="btn btn-emerald btn-sm approve-utr-btn" data-order-id="${window.escapeHtml(p.order_id)}">
                Approve &amp; Activate Plan
              </button>
              <button type="button" class="btn btn-danger btn-sm reject-utr-btn" data-order-id="${window.escapeHtml(p.order_id)}">
                Reject UTR
              </button>
            </div>
          </article>`;
        })
        .join("");

      listEl.querySelectorAll(".approve-utr-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const oid = btn.dataset.orderId;
          const note = (document.getElementById(`payReviewNote_${oid}`)?.value || "").trim();
          btn.disabled = true;
          try {
            const resp = await apiFetch(`/api/admin/payments/${encodeURIComponent(oid)}/approve`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ note }),
            });
            window.psToast(resp.message || "Payment approved and plan activated.", "success");
            await loadOverview();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
          }
        });
      });

      listEl.querySelectorAll(".reject-utr-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const oid = btn.dataset.orderId;
          const reason = (document.getElementById(`payReviewNote_${oid}`)?.value || "").trim() || "UTR not found in bank statement.";
          btn.disabled = true;
          try {
            const resp = await apiFetch(`/api/admin/payments/${encodeURIComponent(oid)}/reject`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ reason }),
            });
            window.psToast(resp.message || "Payment order rejected.", "warning");
            await loadOverview();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      listEl.innerHTML = `<div class="panel"><p style="color:var(--danger);">Could not load pending UTR payments: ${window.escapeHtml(err?.message || "Server error")}</p></div>`;
    }
  }

  // --- SAFETY & WAGE NOT RECEIVED REPORTS ---
  async function loadSafetyReports() {
    const listEl = document.getElementById("safetyReportsList");
    if (!listEl || !adminToken) return;
    try {
      const data = await apiFetch("/api/admin/safety-reports", { headers: authHeaders() });
      const reports = data.safety_reports || data.reports || [];
      const openCount = reports.filter((r) => r.status === "open").length;
      const sideBadge = document.getElementById("sidebarOpenSafety");
      if (sideBadge) sideBadge.textContent = String(openCount);
      if (!reports.length) {
        listEl.innerHTML = `<div class="panel"><p style="color:var(--text-secondary);">No safety or unpaid wage reports submitted yet.</p></div>`;
        return;
      }
      listEl.innerHTML = reports
        .map((r) => {
          const isWage = r.category === "wage_not_received";
          return `
          <article class="item-card">
            <div class="item-header">
              <div>
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <span class="status-label ${isWage ? "blocked" : "pending"}">${window.escapeHtml(r.category.replace(/_/g, " ").toUpperCase())}</span>
                  <span class="status-label ${r.status === "open" ? "pending" : "verified"}">${window.escapeHtml(r.status)}</span>
                  ${r.shift_id ? `<span class="mono" style="font-size:0.78rem; color:var(--text-secondary);">Shift #${r.shift_id}</span>` : ""}
                </div>
                <div style="font-size:0.84rem; margin-top:6px;">
                  <strong>Reporter:</strong> ${window.escapeHtml(r.reporter_name || "User")} (${window.escapeHtml(r.reporter_phone || "—")})
                  → <strong>Reported User:</strong> ${window.escapeHtml(r.target_name || "User")} (${window.escapeHtml(r.target_role || "")}, ${window.escapeHtml(r.target_phone || "—")})
                </div>
              </div>
              <span class="mono" style="font-size:0.76rem; color:var(--text-muted);">${window.escapeHtml(String(r.created_at || "").replace("T", " ").slice(0, 19))}</span>
            </div>
            <p style="font-size:0.86rem; background:var(--bg-canvas-alt); padding:10px 12px; border-radius:8px; margin:10px 0;">${window.escapeHtml(r.description || "")}</p>
            <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
              <input type="text" id="safetyNote_${r.id}" placeholder="Admin resolution note..." style="flex:1; min-width:200px;" value="${window.escapeHtml(r.admin_note || "")}" />
              <button type="button" class="btn btn-danger btn-sm safety-suspend-btn" data-user-id="${r.target_user_id}" data-report-id="${r.id}">
                Suspend Reported User
              </button>
              <button type="button" class="btn btn-emerald btn-sm safety-resolve-btn" data-report-id="${r.id}">
                Mark Resolved
              </button>
            </div>
          </article>`;
        })
        .join("");

      listEl.querySelectorAll(".safety-suspend-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const uid = btn.dataset.userId;
          const rid = btn.dataset.reportId;
          const reason = (document.getElementById(`safetyNote_${rid}`)?.value || "").trim() || "Suspended following safety/wage report.";
          btn.disabled = true;
          try {
            const resp = await apiFetch(`/api/admin/users/${uid}/suspend`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ suspended: true, reason }),
            });
            window.psToast(resp.message || "User suspended.", "warning");
            await loadOverview();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
          }
        });
      });

      listEl.querySelectorAll(".safety-resolve-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const rid = btn.dataset.reportId;
          const note = (document.getElementById(`safetyNote_${rid}`)?.value || "").trim() || "Reviewed by admin.";
          btn.disabled = true;
          try {
            const resp = await apiFetch(`/api/admin/safety-reports/${rid}/resolve`, {
              method: "POST",
              headers: authHeaders(),
              body: JSON.stringify({ status: "resolved", admin_note: note }),
            });
            window.psToast(resp.message || "Report resolved.", "success");
            await loadOverview();
          } catch (err) {
            window.psToast(err.message, "error");
            btn.disabled = false;
          }
        });
      });
    } catch {}
  }

  // --- OWNER-ONLY AUDIT LOGS ---
  async function loadAuditLogs() {
    const tbody = document.getElementById("adminAuditLogsBody");
    if (!tbody || !adminToken || currentAdminRole !== "owner") return;
    try {
      const data = await apiFetch("/api/admin/audit-logs?limit=100", { headers: authHeaders() });
      const logs = data.logs || [];
      if (!logs.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:14px; color:var(--text-muted);">No audit log entries yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = logs
        .map(
          (l) => `
          <tr>
            <td class="mono">${window.escapeHtml(String(l.created_at || "").replace("T", " ").slice(0, 19))}</td>
            <td class="mono">${window.escapeHtml(l.actor_email || l.admin_email || "—")} (${window.escapeHtml(l.actor_role || l.admin_role || "admin")})</td>
            <td><strong>${window.escapeHtml(l.action)}</strong></td>
            <td class="mono">${window.escapeHtml(l.target_label || (l.target_user_id ? `User #${l.target_user_id}` : "—"))}</td>
            <td class="mono">${window.escapeHtml(l.ip_address || "—")}</td>
            <td>${window.escapeHtml(l.details || "—")}</td>
          </tr>`
        )
        .join("");
    } catch {}
  }

  // --- OWNER-ONLY SUPPORT SESSIONS HISTORY ---
  async function loadSupportSessions() {
    const tbody = document.getElementById("adminSupportSessionsBody");
    if (!tbody || !adminToken || currentAdminRole !== "owner") return;
    try {
      const data = await apiFetch("/api/admin/support-sessions", { headers: authHeaders() });
      const sessions = data.sessions || [];
      if (!sessions.length) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:14px; color:var(--text-muted);">No read-only support sessions recorded yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = sessions
        .map((s) => {
          const stLabel = s.is_active ? "ACTIVE" : s.ended_at ? "ENDED" : "EXPIRED";
          const stCls = s.is_active ? "pending" : "verified";
          return `
          <tr>
            <td><strong>${window.escapeHtml(s.target_name || `User #${s.target_user_id}`)}</strong> <span class="mono" style="color:var(--text-muted);">#${s.target_user_id}</span></td>
            <td><span class="status-label brand">${s.target_role === "shopkeeper" ? "Merchant" : "Student"}</span></td>
            <td class="mono">${window.escapeHtml(s.admin_email || "—")}</td>
            <td>${window.escapeHtml(s.reason || "—")}</td>
            <td class="mono">${window.escapeHtml(String(s.started_at || "").replace("T", " ").slice(0, 19))}</td>
            <td class="mono">${window.escapeHtml(String(s.ended_at || s.expires_at || "").replace("T", " ").slice(0, 19))}</td>
            <td><span class="status-label ${stCls}">${stLabel}</span></td>
          </tr>`;
        })
        .join("");
    } catch {}
  }

  async function updateCloudStatusBanner() {
    const metaEl = document.getElementById("cloudSyncMeta");
    if (!metaEl || !window.psFirebase) return;
    const fbUser = window.psFirebase.getCurrentUser();
    if (!fbUser) {
      metaEl.textContent =
        "Permanent encrypted server database active. Sign in with authorized Google Account to sync records permanently to Firebase Firestore Cloud.";
      return;
    }
    try {
      const counts = await window.psFirebase.getCloudCounts();
      metaEl.textContent = `Firebase Cloud Connected (${window.psFirebase.getProjectId()}): ${
        counts.users
      } Users · ${counts.ledger} Immutable Money Transfers · ${counts.kyc} KYC Records · ${
        counts.shifts
      } Shifts stored permanently.`;
    } catch {
      metaEl.textContent = `Firebase Cloud Ready (${window.psFirebase.getProjectId()}) — click "Sync All to Permanent Firestore" to push latest records.`;
    }
  }

  async function triggerCsvBlobDownload(res, fallbackName) {
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Unable to download spreadsheet.");
    }
    const blob = await res.blob();
    const disp = res.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="([^"]+)"/);
    const fileName = match?.[1] || fallbackName;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    window.psToast(`Spreadsheet downloaded (${fileName})`, "success");
  }

  async function downloadCsv(sheet) {
    try {
      const params = new URLSearchParams({ sheet });
      if (activeDateFrom) params.set("from", activeDateFrom);
      if (activeDateTo) params.set("to", activeDateTo);
      const res = await fetch(`/api/admin/spreadsheet/export?${params.toString()}`, {
        headers: authHeaders(),
      });
      await triggerCsvBlobDownload(
        res,
        `pocketshift_master_spreadsheet_${sheet}_${new Date().toISOString().split("T")[0]}.csv`
      );
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function downloadSnapshotFile(snapshotId, sheet) {
    try {
      const res = await fetch(
        `/api/admin/spreadsheet/snapshots/${encodeURIComponent(snapshotId)}/download?sheet=${encodeURIComponent(
          sheet
        )}`,
        { headers: authHeaders() }
      );
      await triggerCsvBlobDownload(res, `pocketshift_${snapshotId}_${sheet}.csv`);
    } catch (err) {
      window.psToast(err.message, "error");
    }
  }

  async function init() {
    window.psWirePasswordToggles();
    await loadAuthStatus();

    // Strict Admin Gate: Admin Email + 10-digit Admin Phone + Admin Password + 6-digit Owner 2FA TOTP
    async function submitAdminLogin() {
      const errNotice = document.getElementById("adminAuthErrorNotice");
      const showGateErr = (msg) => {
        if (errNotice) {
          errNotice.textContent = msg;
          errNotice.classList.remove("hidden");
        }
        window.psToast(msg, "error");
      };
      if (errNotice) {
        errNotice.classList.add("hidden");
        errNotice.textContent = "";
      }

      const owner_email = (document.getElementById("adminEmailInput")?.value || "").trim();
      const owner_phone_raw = (document.getElementById("adminPhoneInput")?.value || "").trim();
      const owner_phone_digits = owner_phone_raw.replace(/\D/g, "");
      const owner_phone_norm =
        owner_phone_digits.length === 12 && owner_phone_digits.startsWith("91")
          ? owner_phone_digits.slice(2)
          : owner_phone_digits.length === 11 && owner_phone_digits.startsWith("0")
            ? owner_phone_digits.slice(1)
            : owner_phone_digits;
      const passcode = document.getElementById("adminPasscodeInput")?.value || "";
      const totp_code = (document.getElementById("adminTotpInput")?.value || "").replace(/\s+/g, "");

      if (!owner_email || !owner_email.includes("@") || owner_phone_norm.length !== 10 || !passcode) {
        showGateErr(
          "Enter your authorized Admin Email, valid 10-digit Admin Phone Number, and Private Password."
        );
        return;
      }
      if (totp_code && !/^\d{6}$/.test(totp_code)) {
        showGateErr("Owner 2FA Authenticator code must be exactly 6 digits.");
        return;
      }
      if (ownerTotpRequired && !canClaimFirstRunPasscode && teamMembersCount === 0 && !/^\d{6}$/.test(totp_code)) {
        showGateErr("Enter your 6-digit Owner 2FA Authenticator (TOTP) code to unlock the Admin Panel.");
        return;
      }

      const endpoint = canClaimFirstRunPasscode
        ? "/api/admin/claim-passcode"
        : "/api/admin/passcode-login";
      const submitBtn = document.getElementById("adminPasscodeSubmitBtn");
      if (submitBtn) submitBtn.disabled = true;
      try {
        const resp = await apiFetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            owner_email,
            owner_phone: owner_phone_norm,
            passcode,
            totp_code,
          }),
        });
        if (!resp || typeof resp.admin_token !== "string" || resp.admin_token.trim().length < 20) {
          throw new Error("Server did not issue a valid Admin session token.");
        }
        adminToken = resp.admin_token;
        sessionStorage.setItem(ADMIN_TOKEN_KEY, adminToken);
        // Strictly verify the issued token against /api/admin/overview BEFORE unlocking the dashboard UI.
        await loadOverview(false, { throwOnError: true });
        document.getElementById("adminPasscodeInput").value = "";
        if (document.getElementById("adminTotpInput")) {
          document.getElementById("adminTotpInput").value = "";
        }
        canClaimFirstRunPasscode = false;
        showDashboard(resp.owner_email, resp.admin_role);
        window.psToast(resp.message || "Private Admin Panel unlocked.", "success");
      } catch (err) {
        sessionStorage.removeItem(ADMIN_TOKEN_KEY);
        adminToken = "";
        overviewData = null;
        showAuthGate();
        showGateErr(err?.message || "Invalid Admin credentials.");
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    }

    document.getElementById("adminPasscodeSubmitBtn")?.addEventListener("click", submitAdminLogin);
    document.getElementById("adminPasscodeInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitAdminLogin();
      }
    });
    document.getElementById("adminTotpInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitAdminLogin();
      }
    });

    document.getElementById("refreshPendingPaymentsBtn")?.addEventListener("click", loadPendingPayments);
    document.getElementById("refreshSafetyReportsBtn")?.addEventListener("click", loadSafetyReports);
    document.getElementById("refreshAuditLogsBtn")?.addEventListener("click", loadAuditLogs);
    document.getElementById("refreshSupportSessionsBtn")?.addEventListener("click", loadSupportSessions);
    document.getElementById("refreshKycQueueBtn")?.addEventListener("click", loadOverview);

    // KYC Management Search & Filters
    document.getElementById("kycSearchInput")?.addEventListener("input", renderKycQueue);
    document.getElementById("kycRoleFilter")?.addEventListener("change", (e) => {
      activeKycRoleFilter = e.target.value || "all";
      renderKycQueue();
    });
    document.querySelectorAll(".kyc-status-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeKycStatusFilter = btn.dataset.status || "all";
        document.querySelectorAll(".kyc-status-filter-btn").forEach((b) => {
          b.classList.toggle("selected", b.dataset.status === activeKycStatusFilter);
        });
        renderKycQueue();
      });
    });

    // Modals: KYC Details & Support Re-Auth
    document.getElementById("closeKycDetailsBtn")?.addEventListener("click", () => {
      document.getElementById("kycDetailsModal")?.classList.add("hidden");
    });
    document.getElementById("closeSupportReauthBtn")?.addEventListener("click", closeSupportReauthModal);
    document.getElementById("cancelSupportReauthBtn")?.addEventListener("click", closeSupportReauthModal);
    document.getElementById("confirmSupportReauthBtn")?.addEventListener("click", submitSupportSessionStart);
    document.getElementById("supportAdminPasswordInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitSupportSessionStart();
      }
    });
    document.getElementById("supportAdminTotpInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitSupportSessionStart();
      }
    });

    document.getElementById("setupOwnerTotpBtn")?.addEventListener("click", async () => {
      const admin_password = (document.getElementById("ownerTotpReauthPassword")?.value || "").trim();
      const totp_code = (document.getElementById("ownerTotpReauthCode")?.value || "").trim();
      if (!admin_password) {
        window.psToast("Enter your Primary Owner password to generate a new 2FA secret.", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/admin/2fa/setup", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ admin_password, totp_code }),
        });
        if (document.getElementById("ownerTotpReauthPassword")) {
          document.getElementById("ownerTotpReauthPassword").value = "";
        }
        const box = document.getElementById("ownerTotpSetupBox");
        const secEl = document.getElementById("ownerTotpSecretText");
        if (secEl) secEl.textContent = resp.secret || "";
        if (box) box.classList.remove("hidden");
        window.psToast("2FA secret generated. Add it to your authenticator app and enter the 6-digit code to activate.", "info");
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    document.getElementById("enableOwnerTotpBtn")?.addEventListener("click", async () => {
      const totp_code = (document.getElementById("ownerTotpConfirmCode")?.value || "").trim();
      if (!totp_code) {
        window.psToast("Enter the 6-digit code from your authenticator app.", "warning");
        return;
      }
      try {
        const resp = await apiFetch("/api/admin/2fa/enable", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ totp_code }),
        });
        if (resp.admin_token) {
          adminToken = resp.admin_token;
          sessionStorage.setItem(ADMIN_TOKEN_KEY, adminToken);
        }
        window.psToast(resp.message || "Owner 2FA enabled.", "success");
        document.getElementById("ownerTotpSetupBox")?.classList.add("hidden");
        await loadOverview();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Close KYC Photo Proof Lightbox
    document.getElementById("closeProofLightboxBtn")?.addEventListener("click", () => {
      document.getElementById("proofLightboxModal")?.classList.add("hidden");
    });

    // Lock Vault / Logout
    document.getElementById("adminLogoutBtn")?.addEventListener("click", async () => {
      clearProofBlobUrls();
      sessionStorage.removeItem(ADMIN_TOKEN_KEY);
      adminToken = "";
      overviewData = null;
      if (window.psFirebase) {
        try {
          await window.psFirebase.signOutFirebase();
        } catch {}
      }
      showAuthGate();
      await loadAuthStatus();
      window.psToast("Owner Vault locked.", "info");
    });

    // Navigation & Drawer
    document.getElementById("mobileMenuBtn")?.addEventListener("click", () => {
      document.getElementById("workspaceSidebar").classList.toggle("open");
      document.getElementById("drawerOverlay").classList.toggle("open");
    });
    document.getElementById("drawerOverlay")?.addEventListener("click", closeMobileDrawer);
    document.querySelectorAll(".sidebar-btn[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.getElementById("refreshOverviewBtn")?.addEventListener("click", async () => {
      await loadOverview();
      window.psToast("Live data refreshed.", "info");
    });

    // Spreadsheet Sheet Filter & Search & Save All 6 Snapshot
    document.querySelectorAll(".sheet-tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeSheet = btn.dataset.sheet;
        document.querySelectorAll(".sheet-tab-btn").forEach((b) => {
          b.classList.toggle("selected", b.dataset.sheet === activeSheet);
        });
        renderMasterSpreadsheet();
      });
    });

    document.getElementById("sheetSearchInput")?.addEventListener("input", renderMasterSpreadsheet);
    document.getElementById("exportAllCsvBtn")?.addEventListener("click", () => downloadCsv("all"));

    // Date Range Quick Presets & Custom From/To Filter
    function isoDateStr(d) {
      return d.toISOString().slice(0, 10);
    }

    document.querySelectorAll(".date-preset-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const preset = btn.dataset.preset;
        document.querySelectorAll(".date-preset-btn").forEach((b) => {
          b.classList.toggle("selected", b.dataset.preset === preset);
        });
        const now = new Date();
        if (preset === "all") {
          activeDateFrom = "";
          activeDateTo = "";
        } else if (preset === "today") {
          const t = isoDateStr(now);
          activeDateFrom = t;
          activeDateTo = t;
        } else if (preset === "7d") {
          const start = new Date(now.getTime() - 6 * 24 * 60 * 60 * 1000);
          activeDateFrom = isoDateStr(start);
          activeDateTo = isoDateStr(now);
        } else if (preset === "30d") {
          const start = new Date(now.getTime() - 29 * 24 * 60 * 60 * 1000);
          activeDateFrom = isoDateStr(start);
          activeDateTo = isoDateStr(now);
        } else if (preset === "month") {
          const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
          activeDateFrom = isoDateStr(start);
          activeDateTo = isoDateStr(now);
        }
        const fromEl = document.getElementById("sheetDateFrom");
        const toEl = document.getElementById("sheetDateTo");
        if (fromEl) fromEl.value = activeDateFrom;
        if (toEl) toEl.value = activeDateTo;
        await loadOverview();
      });
    });

    document.getElementById("applyDateFilterBtn")?.addEventListener("click", async () => {
      activeDateFrom = (document.getElementById("sheetDateFrom")?.value || "").trim();
      activeDateTo = (document.getElementById("sheetDateTo")?.value || "").trim();
      document.querySelectorAll(".date-preset-btn").forEach((b) => b.classList.remove("selected"));
      await loadOverview();
      window.psToast("Date filter applied across all 6 master spreadsheets.", "info");
    });

    document.getElementById("clearDateFilterBtn")?.addEventListener("click", async () => {
      activeDateFrom = "";
      activeDateTo = "";
      const fromEl = document.getElementById("sheetDateFrom");
      const toEl = document.getElementById("sheetDateTo");
      if (fromEl) fromEl.value = "";
      if (toEl) toEl.value = "";
      document.querySelectorAll(".date-preset-btn").forEach((b) => {
        b.classList.toggle("selected", b.dataset.preset === "all");
      });
      await loadOverview();
    });

    document.getElementById("saveAllSnapshotsBtn")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Saving Archive...";
      try {
        const label = (document.getElementById("snapshotLabelInput")?.value || "").trim();
        const resp = await apiFetch("/api/admin/spreadsheet/save-snapshot", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            label,
            from_date: activeDateFrom || undefined,
            to_date: activeDateTo || undefined,
          }),
        });
        if (document.getElementById("snapshotLabelInput")) {
          document.getElementById("snapshotLabelInput").value = "";
        }
        window.psToast(resp.message, "success");
        await loadOverview(true);
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Save Permanent Snapshot";
      }
    });

    // Option A: Toggle Instant Free Registration Test Mode (Strictly Admin Panel)
    document.getElementById("toggleFreeTestModeBtn")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const currentlyOn = Boolean(overviewData?.test_mode?.free_registration_test_mode);
      btn.disabled = true;
      try {
        const resp = await apiFetch("/api/admin/free-passes/test-mode", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            free_registration_test_mode: !currentlyOn,
          }),
        });
        window.psToast(resp.message, !currentlyOn ? "success" : "info");
        await loadOverview(true);
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    // Option B: Create Phone/Email Allowlist Rule (No Code Box on Student App)
    document.getElementById("createFreePassBtn")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const resp = await apiFetch("/api/admin/free-passes/create", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            code: document.getElementById("fpCustomCode")?.value || "",
            role: document.getElementById("fpTargetRole")?.value || "student",
            target_phone: document.getElementById("fpTargetPhone")?.value || "",
            target_email: document.getElementById("fpTargetEmail")?.value || "",
            max_uses: Number(document.getElementById("fpMaxUses")?.value || 1),
            note: document.getElementById("fpNote")?.value || "",
          }),
        });
        window.psToast(resp.message, "success");
        ["fpCustomCode", "fpTargetPhone", "fpTargetEmail", "fpNote"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.value = "";
        });
        await loadOverview(true);
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    // Admin Team Access: Owner Add Team Member (Email + Phone + Password required)
    document.getElementById("addTeamMemberBtn")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const resp = await apiFetch("/api/admin/team/add", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            name: document.getElementById("teamMemberName")?.value || "",
            email: document.getElementById("teamMemberEmail")?.value || "",
            phone: document.getElementById("teamMemberPhone")?.value || "",
            passcode: document.getElementById("teamMemberPasscode")?.value || "",
            role: document.getElementById("teamMemberRole")?.value || "kyc_reviewer",
            can_view_kyc_docs: Boolean(document.getElementById("teamMemberCanViewDocs")?.checked),
          }),
        });
        window.psToast(resp.message, "success");
        ["teamMemberName", "teamMemberEmail", "teamMemberPhone", "teamMemberPasscode"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.value = "";
        });
        if (document.getElementById("teamMemberCanViewDocs")) {
          document.getElementById("teamMemberCanViewDocs").checked = false;
        }
        await loadOverview();
      } catch (err) {
        window.psToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    // Permanent Cloud Firestore Sync Button
    document.getElementById("syncFirestoreBtn")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      if (!window.psFirebase) {
        window.psToast("Firebase client SDK not loaded.", "error");
        return;
      }
      if (!overviewData) await loadOverview();
      btn.disabled = true;
      btn.textContent = "Syncing to Cloud...";
      try {
        if (!window.psFirebase.getCurrentUser()) {
          await window.psFirebase.signInOwnerWithGoogle();
        }
        const res = await window.psFirebase.syncOverviewToFirestore(overviewData);
        window.psToast(
          `Permanent Firestore Sync Complete: ${res.syncedUsers} users, ${res.syncedLedger} money transfers, ${res.syncedKyc} KYC, ${res.syncedShifts} shifts.`,
          "success"
        );
        await updateCloudStatusBanner();
      } catch (err) {
        window.psToast(err.message || "Firestore cloud sync failed.", "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Sync All to Permanent Firestore";
      }
    });

    // Option C: Direct Free Student Registration
    document.getElementById("registerFreeStudentBtn")?.addEventListener("click", async () => {
      const password = document.getElementById("freeStuPassword").value;
      const confirmPwd = document.getElementById("freeStuConfirmPassword").value;
      if (!password || password.length < 8) {
        window.psToast("Password must be at least 8 characters with letters and numbers.", "warning");
        return;
      }
      if (password !== confirmPwd) {
        window.psToast("Password and Confirm Password do not match.", "error");
        return;
      }
      try {
        const resp = await apiFetch("/api/admin/students/register-free", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            name: document.getElementById("freeStuName").value,
            phone: document.getElementById("freeStuPhone").value,
            email: document.getElementById("freeStuEmail").value,
            institution_type: document.getElementById("freeStuInst").value,
            location: document.getElementById("freeStuLocation").value,
            skills: document.getElementById("freeStuSkills").value,
            password,
            auto_approve_kyc: document.getElementById("freeStuAutoKyc").checked,
          }),
        });
        window.psToast(resp.message, "success");
        ["freeStuName", "freeStuPhone", "freeStuEmail", "freeStuInst", "freeStuLocation", "freeStuSkills", "freeStuPassword", "freeStuConfirmPassword"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.value = "";
        });
        document.getElementById("freeStuAutoKyc").checked = false;
        await loadOverview();
      } catch (err) {
        window.psToast(err.message, "error");
      }
    });

    // Users Control Filters (7 Modes) & Re-Authenticated View as Customer
    document.querySelectorAll(".user-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeRoleFilter = btn.dataset.filter || btn.dataset.role || "all";
        document.querySelectorAll(".user-filter-btn").forEach((b) => {
          b.classList.toggle("selected", (b.dataset.filter || b.dataset.role) === activeRoleFilter);
        });
        renderUsersControl();
      });
    });
    document.getElementById("userControlSearch")?.addEventListener("input", renderUsersControl);

    document.getElementById("adminRetryOverviewBtn")?.addEventListener("click", () => {
      loadOverview();
    });

    async function handleQuickPortalEntry() {
      const role = document.getElementById("adminQuickEnterRole")?.value || "any";
      const query = (document.getElementById("adminQuickEnterQuery")?.value || "").trim();
      if (!query) {
        window.psToast("Enter a Student Name, Email, Phone, or Merchant Shop Name first.", "warning");
        return;
      }
      openSupportReauthModal({ query, role }, query);
    }

    document.getElementById("adminQuickEnterBtn")?.addEventListener("click", handleQuickPortalEntry);
    document.getElementById("adminQuickEnterQuery")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleQuickPortalEntry();
      }
    });

    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && adminToken && Date.now() - lastOverviewLoadedAt > 4000) {
        loadOverview();
      }
    });

    // Restore active vault session if token exists
    if (adminToken) {
      try {
        await loadOverview(false, { throwOnError: true });
        showDashboard(currentAdminEmail || "Owner Session Active", currentAdminRole);
      } catch {
        sessionStorage.removeItem(ADMIN_TOKEN_KEY);
        adminToken = "";
        overviewData = null;
        showAuthGate();
      }
    } else {
      showAuthGate();
    }
  }

  init();
})();

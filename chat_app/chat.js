(function () {
  const log = document.getElementById("log");
  const inp = document.getElementById("in");
  const btn = document.getElementById("send");
  let hist = [];
  let busy = false;

  function add(role, text) {
    const d = document.createElement("div");
    d.className = "m " + (role === "user" ? "u" : "a");
    d.textContent = text;
    log.appendChild(d);
    log.scrollTop = log.scrollHeight;
    return d;
  }

  function getAuthToken() {
    try {
      return localStorage.getItem("ps_student_token") || localStorage.getItem("ps_merchant_token") || "";
    } catch {
      return "";
    }
  }

  function renderSignInNotice() {
    const d = document.createElement("div");
    d.className = "m a";
    d.appendChild(document.createTextNode("Sign in required to chat with PocketShift AI: "));
    const stu = document.createElement("a");
    stu.href = "/student/";
    stu.textContent = "Student Portal";
    stu.style.color = "var(--me)";
    stu.style.fontWeight = "600";
    const sep = document.createTextNode(" or ");
    const mer = document.createElement("a");
    mer.href = "/shopkeeper/";
    mer.textContent = "Merchant Console";
    mer.style.color = "var(--me)";
    mer.style.fontWeight = "600";
    d.append(stu, sep, mer, document.createTextNode("."));
    log.appendChild(d);
    log.scrollTop = log.scrollHeight;
  }

  if (!getAuthToken()) {
    renderSignInNotice();
  }

  async function send(text) {
    text = (text || "").trim();
    if (!text || busy) return;
    const token = getAuthToken();
    if (!token) {
      renderSignInNotice();
      return;
    }
    busy = true;
    btn.disabled = true;
    inp.value = "";
    add("user", text);
    hist.push({ role: "user", content: text });
    const out = add("assistant", "…");
    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
        body: JSON.stringify({ messages: hist }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || "Request failed");
      out.textContent = data.text || "";
      hist.push({ role: "assistant", content: data.text || "" });
    } catch (e) {
      hist.pop();
      out.textContent =
        e && e.message && e.message !== "Request failed"
          ? e.message
          : "Something went wrong. Please try again.";
    }
    busy = false;
    btn.disabled = false;
    inp.focus();
  }

  document.getElementById("f").addEventListener("submit", (e) => {
    e.preventDefault();
    send(inp.value);
  });
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      send(inp.value);
    }
  });
  document.getElementById("clr").addEventListener("click", () => {
    if (!busy) {
      hist = [];
      log.innerHTML = "";
      inp.focus();
    }
  });
})();

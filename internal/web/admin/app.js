// file-share admin dashboard. The admin token lives only in this closure:
// never in cookies or web storage, which uploaded pages on this origin could
// read. All page content is built with textContent, never parsed as HTML,
// because log fields (user agents, referrers) come from visitors.
(() => {
  "use strict";
  let token = "";
  let me = null;
  let fileFilter = null;
  let oldest = 0;
  let lastIssuedToken = "";

  const $ = (id) => document.getElementById(id);
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  };
  const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");

  async function api(path, opts) {
    const headers = { Authorization: "Bearer " + token };
    let body;
    if (opts && opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, {
      method: (opts && opts.method) || "GET",
      headers,
      body,
      cache: "no-store",
      credentials: "omit",
    });
    if (res.status === 401) throw new Error("unauthorized");
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function clearIssuedToken() {
    lastIssuedToken = "";
    $("issued-token").hidden = true;
    $("issued-token-label").textContent = "";
    $("issued-token-value").textContent = "";
  }

  function showIssuedToken(email, secret) {
    lastIssuedToken = secret;
    $("issued-token-label").textContent = "Secret token for " + email;
    $("issued-token-value").textContent = secret;
    $("issued-token").hidden = false;
  }

  function showLogin(message) {
    token = "";
    me = null;
    clearIssuedToken();
    $("dashboard").hidden = true;
    $("login-view").hidden = false;
    $("login-error").hidden = !message;
    $("login-error").textContent = message || "";
    $("token").value = "";
    $("token").focus();
  }

  function isSuperAdmin() {
    return !!(me && (me.is_root || me.role === "super_admin"));
  }

  async function signIn(event) {
    event.preventDefault();
    token = $("token").value.trim();
    $("token").value = "";
    try {
      me = await api("/api/admin/me");
      await loadFiles();
    } catch (err) {
      showLogin(err.message === "unauthorized" ? "That token is not valid." : err.message);
      return;
    }
    $("whoami").textContent = me.email ? (me.email + " (" + me.role + ")") : "Admin token";
    $("users-section").hidden = !!me.single_user_mode;
    const roleSelect = $("new-user-role");
    roleSelect.hidden = !isSuperAdmin();
    roleSelect.value = "user";
    $("login-view").hidden = true;
    $("dashboard").hidden = false;
    if (!me.single_user_mode) {
      await loadUsers();
    }
    await loadListening();
    await loadLog(false);
  }

  async function guarded(fn) {
    try {
      await fn();
    } catch (err) {
      if (err.message === "unauthorized") showLogin("Session ended. Sign in again.");
      else alert("Error: " + err.message);
    }
  }

  async function loadUsers() {
    if (!me || me.single_user_mode) return;
    $("users-error").hidden = true;
    const data = await api("/api/admin/users");
    const body = $("users-table").tBodies[0];
    body.replaceChildren();
    for (const u of data.users) {
      const row = el("tr");
      const statusCell = el("td");
      statusCell.append(el("span", u.active ? "active" : "disabled", "badge " + (u.active ? "view" : "denied")));
      row.append(
        el("td", u.email, "wrap"),
        el("td", u.name || "—", "wrap"),
        el("td", u.role),
        statusCell,
        el("td", when(u.created_at)),
      );
      const actions = el("td", null, "actions");
      const canManage = isSuperAdmin() ? u.role !== "super_admin" : u.role === "user";
      const canRotate = isSuperAdmin() || u.role === "user" || (me && u.id === me.user_id);

      if (canRotate && u.active) {
        const rotBtn = el("button", "Rotate token", "link");
        rotBtn.type = "button";
        rotBtn.addEventListener("click", () => guarded(async () => {
          if (!confirm("Rotate secret token for " + u.email + "? Their previous token will stop working immediately.")) return;
          const res = await api("/api/admin/users/" + encodeURIComponent(u.id) + "/token", { method: "POST" });
          showIssuedToken(res.user.email, res.token);
          await loadUsers();
        }));
        actions.append(rotBtn);
      }

      if (canManage) {
        if (isSuperAdmin()) {
          const nextRole = u.role === "admin" ? "user" : "admin";
          const roleBtn = el("button", u.role === "admin" ? "Demote" : "Make admin", "link");
          roleBtn.type = "button";
          roleBtn.addEventListener("click", () => guarded(async () => {
            await api("/api/admin/users/" + encodeURIComponent(u.id), { method: "PATCH", body: { role: nextRole } });
            await loadUsers();
          }));
          actions.append(roleBtn);
        }

        const toggleBtn = el("button", u.active ? "Disable" : "Enable", "link");
        toggleBtn.type = "button";
        toggleBtn.addEventListener("click", () => guarded(async () => {
          await api("/api/admin/users/" + encodeURIComponent(u.id), { method: "PATCH", body: { active: !u.active } });
          await loadUsers();
        }));
        actions.append(toggleBtn);

        const delBtn = el("button", "Delete", "link");
        delBtn.type = "button";
        delBtn.addEventListener("click", () => guarded(async () => {
          if (!confirm("Delete user " + u.email + "? Their existing files remain, but their tokens stop working.")) return;
          await api("/api/admin/users/" + encodeURIComponent(u.id), { method: "DELETE" });
          await loadUsers();
        }));
        actions.append(delBtn);
      }

      row.append(actions);
      body.append(row);
    }
    $("users-empty").hidden = data.users.length > 0;
  }

  async function addUser(event) {
    event.preventDefault();
    $("users-error").hidden = true;
    const email = $("new-user-email").value.trim();
    const name = $("new-user-name").value.trim();
    const role = isSuperAdmin() ? $("new-user-role").value : "user";
    try {
      const res = await api("/api/admin/users", { method: "POST", body: { email, name, role } });
      $("new-user-email").value = "";
      $("new-user-name").value = "";
      $("new-user-role").value = "user";
      showIssuedToken(res.user.email, res.token);
      await loadUsers();
    } catch (err) {
      if (err.message === "unauthorized") {
        showLogin("Session ended. Sign in again.");
        return;
      }
      $("users-error").textContent = err.message;
      $("users-error").hidden = false;
    }
  }

  async function loadFiles() {
    const data = await api("/api/admin/files");
    const body = $("files-table").tBodies[0];
    body.replaceChildren();
    for (const f of data.files) {
      const row = el("tr");
      const name = el("td");
      const link = el("a", f.name);
      link.href = f.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      name.append(link);
      const protection = [];
      if (f.has_password) protection.push("password");
      if (f.allowed_emails && f.allowed_emails.length) protection.push(f.allowed_emails.join(", "));
      row.append(name, el("td", protection.join(" + ") || "Public", "wrap"), el("td", when(f.expires_at)), el("td", f.views), el("td", f.viewers), el("td", f.denied), el("td", when(f.last_viewed_at)));
      const action = el("td");
      const button = el("button", "Show log", "link");
      button.type = "button";
      button.addEventListener("click", () => {
        fileFilter = { id: f.id, name: f.name };
        guarded(() => loadLog(false));
        $("log-table").scrollIntoView({ behavior: "smooth" });
      });
      action.append(button);
      row.append(action);
      body.append(row);
    }
    $("files-empty").hidden = data.files.length > 0;
  }

  const size = (n) => {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + " " + units[i];
  };

  async function loadListening() {
    const params = new URLSearchParams({ buckets: "50" });
    const ns = $("listening-namespace").value.trim();
    if (ns) params.set("namespace", ns);
    const days = $("listening-since").value;
    if (days) params.set("since", new Date(Date.now() - Number(days) * 86400000).toISOString().replace(/\.\d+Z$/, "Z"));
    const data = await api("/api/admin/listening?" + params);
    const body = $("listening-table").tBodies[0];
    body.replaceChildren();
    for (const f of data.files) {
      const row = el("tr");
      const bar = el("td");
      const strip = el("div", null, "coverage");
      const most = Math.max(1, ...f.coverage);
      f.coverage.forEach((n, i) => {
        const cell = el("span");
        // CSSOM writes are allowed under style-src 'self'.
        cell.style.opacity = n ? String(0.2 + 0.8 * (n / most)) : "0.05";
        cell.title = Math.round((i / f.coverage.length) * 100) + "%: " + n + " listener" + (n === 1 ? "" : "s");
        strip.append(cell);
      });
      bar.append(strip);
      const who = f.listeners_detail.map((l) => l.user_agent + " · " + l.ip + " · " + Math.round(l.covered * 100) + "%").join("\n");
      const listeners = el("td", f.listeners);
      listeners.title = who;
      row.append(el("td", f.name || f.file_id, "wrap"), el("td", f.requests), listeners, el("td", f.full_downloads),
        el("td", size(f.bytes_served)), el("td", when(f.last_at)), bar);
      body.append(row);
    }
    $("listening-empty").hidden = data.files.length > 0;
  }

  async function loadLog(append) {
    const params = new URLSearchParams({ limit: "200" });
    if ($("event-filter").value) params.set("event", $("event-filter").value);
    if ($("search").value.trim()) params.set("q", $("search").value.trim());
    if (fileFilter) params.set("file", fileFilter.id);
    if (append && oldest) params.set("before", String(oldest));
    $("file-filter").hidden = !fileFilter;
    $("file-filter-name").textContent = fileFilter ? fileFilter.name : "";

    const data = await api("/api/admin/access?" + params);
    const body = $("log-table").tBodies[0];
    if (!append) body.replaceChildren();
    for (const e of data.events) {
      const row = el("tr");
      const event = el("td");
      event.append(el("span", e.event.replace(/_/g, " "), "badge " + e.event));
      const ip = el("td", (e.ip || "—") + (e.country ? " · " + e.country : ""));
      ip.title = "socket " + (e.remote_addr || "?") + (e.forwarded_for ? "; X-Forwarded-For " + e.forwarded_for : "");
      const ua = el("td", e.user_agent, "wrap");
      row.append(
        el("td", when(e.at)), event, el("td", e.name || e.namespace || "—", "wrap"), el("td", e.email || "—"),
        el("td", (e.via || "").replace(/_/g, " ") || "—"), ip, ua, el("td", e.referer || "—", "wrap"), el("td", e.status || "—"),
      );
      body.append(row);
    }
    if (data.events.length) oldest = data.events[data.events.length - 1].id;
    $("more").hidden = data.events.length < 200;
    $("log-empty").hidden = body.rows.length > 0;
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("login-form").addEventListener("submit", signIn);
    $("logout").addEventListener("click", () => showLogin(""));
    $("add-user-form").addEventListener("submit", addUser);
    $("copy-token").addEventListener("click", () => {
      if (lastIssuedToken && navigator.clipboard) navigator.clipboard.writeText(lastIssuedToken);
    });
    $("dismiss-token").addEventListener("click", clearIssuedToken);
    $("refresh").addEventListener("click", () => guarded(async () => {
      if (me && !me.single_user_mode) await loadUsers();
      await loadFiles();
      await loadListening();
      await loadLog(false);
    }));
    $("listening-filters").addEventListener("submit", (event) => { event.preventDefault(); guarded(loadListening); });
    $("listening-since").addEventListener("change", () => guarded(loadListening));
    $("filters").addEventListener("submit", (event) => { event.preventDefault(); guarded(() => loadLog(false)); });
    $("event-filter").addEventListener("change", () => guarded(() => loadLog(false)));
    $("clear-file").addEventListener("click", () => { fileFilter = null; guarded(() => loadLog(false)); });
    $("more").addEventListener("click", () => guarded(() => loadLog(true)));
  });
})();

"use strict";
const el = (id) => document.getElementById(id);
const token = location.hash.slice(1);
history.replaceState(null, "", "/");
const screens = {
  resume: [
    "Resume",
    "Finish setup",
    "A site configuration already exists in this installation.",
    "Finish initialization",
  ],
  site: [
    "Website",
    "Add your website",
    "Choose the public domain you want MirsOx to protect.",
    "Continue →",
  ],
  origin: [
    "Application",
    "Connect your application",
    "Tell MirsOx where to forward requests after inspection.",
    "Review site →",
  ],
  review: [
    "Review",
    "Review your site",
    "Review your connection settings and initial policy.",
    "Initialize site",
  ],
  edit: [
    "Configuration",
    "Manage your sites",
    "Edit a connection or open advanced settings for routes and limits.",
    "Save and continue",
  ],
  certificate: [
    "Certificate",
    "Secure visitor traffic",
    "Install a matching certificate and key, or continue if they’re already on the server.",
    "Install certificate",
  ],
  deploy: [
    "Deployment",
    "Check the installation",
    "Verify the configuration before applying it. Checks contact each application.",
    "Run checks",
  ],
  done: [
    "Complete",
    "MirsOx is running",
    "Your sites are now active. Use the Operations console for traffic, policies and alerts.",
    "End session",
  ],
};
let state,
  step,
  draft,
  editing,
  entries,
  customName = false,
  firstRun = false,
  adding = false,
  busy = false;
const fields = () => ({
  site: el("name").value.trim(),
  host: el("host").value.trim(),
  origin: el("address").value.trim(),
  tls: el("tlsRow").hidden ? "" : el("tls").value.trim(),
  network: adding || state.keepNetwork ? "" : el("network").value.trim(),
});
async function api(action, values = {}) {
  const response = await fetch("/" + action, {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: JSON.stringify({ revision: state?.revision, ...values }),
  });
  const data = await response.json();
  if (!response.ok)
    throw new Error(data.error || "Check the setup terminal and try again.");
  return data;
}
function syncInputs() {
  for (const input of document.querySelectorAll(
    "section input,section textarea",
  ))
    input.disabled = Boolean(input.closest("[hidden]"));
}
function renderSites() {
  const list = el("sites");
  list.replaceChildren();
  if (!entries.length) {
    list.textContent = "Add your first site or use the advanced editor.";
    el("advanced").open = true;
  }
  for (const entry of entries) {
    const row = document.createElement("div"),
      info = document.createElement("div");
    const name = document.createElement("strong"),
      detail = document.createElement("small");
    name.textContent = entry.host;
    detail.textContent =
      entry.site + " · " + (entry.origin || "Custom configuration");
    info.append(name, detail);
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "plain";
    edit.textContent = entry.block ? "Edit" : "Edit TOML";
    edit.onclick = () => {
      if (entry.block && el("config").value.includes(entry.block))
        startSite(entry);
      else {
        el("advanced").open = true;
        el("config").focus();
      }
    };
    row.className = "bar";
    row.append(info, edit);
    list.append(row);
  }
}
function startSite(entry) {
  editing = entry;
  adding = true;
  el("name").readOnly = Boolean(editing);
  el("name").value = entry?.site || "";
  el("host").value = entry?.host || "";
  el("address").value = entry?.origin || "";
  el("tls").value = entry?.tls || "";
  el("network").value = "";
  customName = Boolean(editing);
  updateOrigin();
  show("site");
}
function show(id) {
  if (id === "edit") firstRun = false;
  step = id;
  const path =
    id === "resume"
      ? ["resume", "edit", "certificate", "deploy"]
      : state.initialized && !adding && !firstRun
        ? ["edit", "certificate", "deploy"]
        : [
            "site",
            "origin",
            "review",
            ...(adding ? ["edit"] : ["certificate", "deploy"]),
          ];
  const current = id === "done" ? path.length : path.indexOf(id);
  el("steps").replaceChildren();
  path.forEach((key, i) => {
    const item = document.createElement("li"),
      badge = document.createElement("span");
    badge.textContent = i < current ? "✓" : String(i + 1);
    if (i < current) item.className = "past";
    if (i === current) item.setAttribute("aria-current", "step");
    item.append(badge, screens[key][0]);
    el("steps").append(item);
  });
  el("mode").textContent = adding
    ? editing
      ? "Edit site"
      : "Add a site"
    : state.initialized && !firstRun
      ? "Site configuration"
      : "Site setup";
  el("position").textContent =
    id === "done" ? "Complete" : "Step " + (current + 1) + " of " + path.length;
  const [, title, intro, next] = screens[id];
  el("form").hidden = false;
  el("error").hidden = true;
  for (const key of Object.keys(screens)) el(key).hidden = key !== id;
  document.title = title + " · MirsOx";
  el("title").textContent = title;
  el("intro").textContent = intro;
  el("back").hidden = (current === 0 && !adding) || id === "done";
  el("back").textContent = adding && id === "site" ? "Cancel" : "Back";
  el("next").textContent = next;
  el("netRow").hidden = adding || state.keepNetwork;
  el("found").hidden = !state.partial;
  el("found").textContent = state.adoption
    ? "Found the " +
      state.adoption +
      " database. Set up a production site and confirm adoption at review. Demo sites won’t be copied."
    : "Setup was started earlier. Existing credentials and network settings will be kept.";
  el("adoption").hidden = !state.adoption || !["review", "resume"].includes(id);
  el("adopt").checked = false;
  if (!el("adoption").hidden) {
    el("adoptionNote").textContent =
      "Adopt the " +
      state.adoption +
      " installation for production. Deployment may replace demo services and expose ports 80 and 443 on all interfaces.";
    el("next").textContent = "Adopt installation";
  }
  if (id === "resume") el("existing").textContent = state.text;
  if (id === "edit") renderSites();
  if (id === "site" && editing) {
    el("title").textContent = "Edit " + editing.site;
    el("intro").textContent =
      "Update the hostname or application while keeping the site ID.";
  }
  el("checklist").hidden = state.checked;
  el("results").replaceChildren();
  if (id === "deploy" && state.checked) {
    const notices =
      state.results?.filter((line) => line.startsWith("notice")).length || 0;
    el("passed").textContent = notices
      ? "Checks passed with " +
        notices +
        (notices === 1 ? " notice" : " notices")
      : "All checks passed";
    for (const line of state.results || []) {
      const row = document.createElement("p");
      row.className = line.startsWith("notice") ? "notice" : "result";
      row.textContent = line
        .replace(/^ok\s+/, "✓  ")
        .replace(/^notice\s+/, "Notice · ");
      el("results").append(row);
    }
  }
  el("build").hidden = !state.source || state.checked;
  el("approval").hidden = !state.checked;
  el("approve").checked = false;
  if (id === "review") {
    const values = fields();
    el("summary").replaceChildren();
    for (const [label, value] of Object.entries({
      "Public hostname": values.host,
      "Site ID": values.site,
      Application: values.origin,
      "TLS name": values.tls,
      Network: values.network,
      "Bot filter": "Observe",
      "Page quota": "1,200 requests per visitor per minute",
    })) {
      if (!value) continue;
      const dt = document.createElement("dt"),
        dd = document.createElement("dd");
      dt.textContent = label;
      dd.textContent = value;
      el("summary").append(dt, dd);
    }
    el("preview").textContent = draft;
    el("reviewNote").textContent = adding
      ? "This adds a draft to the editor. Save it to update the configuration."
      : "Initialization creates configuration files and private credentials. It does not start the gateway.";
    if (adding)
      el("next").textContent = editing ? "Update draft" : "Add to editor";
  }
  if (id === "deploy" && state.checked) {
    el("title").textContent = "Apply configuration";
    el("intro").textContent =
      "MirsOx will repeat the checks before changing services.";
    el("next").textContent = "Apply and start";
  }
  syncInputs();
  el("title").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
function updateOrigin() {
  const clear = el("address").value.startsWith("http://");
  el("tlsRow").hidden = clear;
  el("cleartext").hidden = !clear;
  syncInputs();
}
el("address").oninput = updateOrigin;
el("name").oninput = () => {
  customName = true;
};
el("host").oninput = () => {
  if (customName || editing) return;
  const labels = el("host").value.trim().toLowerCase().split(".");
  const first = labels[0] === "www" ? labels[1] || "" : labels[0];
  el("name").value = first
    .replace(/^[^a-z]+/, "")
    .replace(/[^a-z0-9-]/g, "")
    .slice(0, 32);
};
el("add").onclick = () => startSite(null);
el("config").oninput = () => {
  el("sites").textContent =
    "Unsaved manual edits. Save to refresh the site list.";
};
el("back").onclick = () => {
  if (step === "site") {
    adding = false;
    show("edit");
  } else
    show(
      {
        origin: "site",
        review: "origin",
        certificate: "edit",
        deploy: "certificate",
      }[step],
    );
};
async function task(message, fn) {
  if (busy) return;
  busy = true;
  el("error").hidden = true;
  el("status").textContent = message;
  for (const control of document.querySelectorAll("button,input,textarea"))
    control.disabled = true;
  try {
    await fn();
  } catch (err) {
    const target = el(el("form").hidden ? "fatal" : "error");
    target.textContent =
      err instanceof TypeError
        ? "Connection lost. Check the setup terminal before retrying."
        : err.message;
    target.hidden = false;
    target.scrollIntoView({ block: "nearest" });
  } finally {
    busy = false;
    el("status").textContent = "";
    for (const button of document.querySelectorAll("button"))
      button.disabled = false;
    syncInputs();
  }
}
async function closeSession() {
  await api("close");
  el("content").replaceChildren();
  el("close").hidden = true;
  el("mode").textContent = "Session ended";
  document.querySelector(".session").hidden = true;
  const message = document.createElement("h1");
  message.textContent = "Session ended";
  el("content").append(message, "You can close this tab.");
  el("steps").replaceChildren();
  document.querySelector("footer").hidden = true;
}
el("close").onclick = () => task("Closing…", closeSession);
el("skip").onclick = () => show("deploy");
el("form").onsubmit = (event) => {
  event.preventDefault();
  const message =
    step === "deploy"
      ? state.checked
        ? "Starting services and verifying traffic…"
        : "Checking the deployment…"
      : "Working…";
  task(message, async () => {
    switch (step) {
      case "site":
        show("origin");
        break;
      case "origin":
        draft = (await api("preview", fields())).text;
        show("review");
        break;
      case "resume":
      case "review":
        if (adding) {
          const current = el("config").value;
          const text = editing
            ? current.replace(editing.block, () => draft)
            : current + "\n" + draft;
          entries = (await api("draft", { text })).entries;
          el("config").value = text;
          adding = false;
          show("edit");
          el("config").scrollTop = el("config").scrollHeight;
        } else {
          const values = step === "resume" ? { resume: "keep" } : fields();
          if (el("adopt").checked) values.confirm = "adopt";
          state = await api("init", values);
          firstRun = step === "review";
          el("config").value = state.text;
          entries = state.entries;
          show(firstRun ? "certificate" : "edit");
        }
        break;
      case "edit":
        if (el("config").value !== state.text) {
          state = await api("save", { text: el("config").value });
          entries = state.entries;
        }
        show("certificate");
        break;
      case "certificate": {
        const chain = el("chain").files[0],
          key = el("key").files[0];
        if (chain.size + key.size > 480 * 1024)
          throw new Error("Choose PEM files under 480 KiB combined.");
        state = await api("certificate", {
          cert: await chain.text(),
          key: await key.text(),
        });
        el("chain").value = el("key").value = "";
        show("deploy");
        break;
      }
      case "deploy":
        if (state.checked) {
          if (!el("approve").checked)
            throw new Error("Confirm the restart first.");
          await api("up", { confirm: "apply" });
          show("done");
        } else {
          state = await api("check");
          show("deploy");
        }
        break;
      case "done":
        await closeSession();
        break;
    }
  });
};
task("Loading configuration…", async () => {
  state = await api("state");
  el("config").value = state.text;
  entries = state.entries;
  show(state.initialized ? "edit" : state.resume ? "resume" : "site");
});

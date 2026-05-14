const state = {
  overview: null,
  services: [],
  traffic: [],
  trafficStatus: null,
  containers: [],
  events: [],
  token: localStorage.getItem("monitorToken") || "",
};

const $ = (id) => document.getElementById(id);

function headers() {
  return state.token ? { Authorization: `Bearer ${state.token}` } : {};
}

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, headers: { ...headers(), ...(options.headers || {}) } });
  if (!res.ok) {
    throw new Error(`${res.status} ${res.statusText}`);
  }
  return res.json();
}

function bytes(value) {
  if (!value) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = value;
  let idx = 0;
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024;
    idx += 1;
  }
  return `${n.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function renderOverview() {
  const ov = state.overview;
  if (!ov) return;
  $("subtitle").textContent = `最后刷新 ${new Date(ov.time).toLocaleString()} · proc: ${ov.host_proc}`;
  $("serviceCount").textContent = ov.service_count;
  $("eventCount").textContent = ov.event_count;
  $("dockerCount").textContent = ov.docker_available ? `${ov.docker_running}/${ov.docker_count}` : "不可用";
  $("loadAvg").textContent = [ov.load.one, ov.load.five, ov.load.fifteen].filter(Boolean).join(" / ") || "-";
  const total = ov.memory.MemTotal;
  const available = ov.memory.MemAvailable;
  $("memory").textContent = total && available ? `${bytes(total - available)} / ${bytes(total)}` : "-";

  $("processes").innerHTML = ov.top_processes
    .map(
      (proc) => `
        <div class="process">
          <strong>${escapeHtml(proc.command || "unknown")}</strong>
          <small>PID ${proc.pid} · RSS ${bytes(proc.rss)} · ${escapeHtml(proc.state || "")}</small>
        </div>
      `,
    )
    .join("");
}

function renderTraffic() {
  const term = $("trafficFilter").value.trim().toLowerCase();
  const rows = state.traffic.filter((row) => JSON.stringify(row).toLowerCase().includes(term));
  $("trafficCount").textContent = state.trafficStatus?.running ? state.traffic.length : "不可用";
  $("traffic").innerHTML =
    rows
      .map(
        (row) => `
          <tr>
            <td>${row.proto}</td>
            <td>${row.port}</td>
            <td class="command" title="${escapeHtml(row.command || "")}">${escapeHtml(row.command || "-")}</td>
            <td>${row.in_packets} 包 / ${bytes(row.in_bytes)}</td>
            <td>${row.out_packets} 包 / ${bytes(row.out_bytes)}</td>
            <td class="${row.errors ? "status-error" : ""}">${row.errors}${row.rst ? ` / RST ${row.rst}` : ""}</td>
            <td>${row.last_seen ? new Date(row.last_seen).toLocaleTimeString() : "-"}</td>
          </tr>
        `,
      )
      .join("") ||
    `<tr><td colspan="7">${state.trafficStatus?.error ? `抓包不可用：${escapeHtml(state.trafficStatus.error)}` : "还没有捕获到端口流量"}</td></tr>`;
}

function renderContainers() {
  const term = $("dockerFilter").value.trim().toLowerCase();
  const rows = state.containers.filter((container) => JSON.stringify(container).toLowerCase().includes(term));
  $("containers").innerHTML =
    rows
      .map(
        (container) => `
          <tr>
            <td><span class="pill ${container.running ? "pill-ok" : "pill-off"}">${escapeHtml(container.status)}</span></td>
            <td class="command" title="${escapeHtml(container.id)}">${escapeHtml(container.name)}</td>
            <td class="command" title="${escapeHtml(container.image_name)}">${escapeHtml(container.image_name || container.image)}</td>
            <td class="command">${escapeHtml((container.ports || []).join(", ") || "-")}</td>
            <td>${container.exit_code ?? "-"}</td>
          </tr>
        `,
      )
      .join("") || '<tr><td colspan="5">没有容器，或 Docker socket 不可读</td></tr>';

  const current = $("dockerLogContainer").value;
  $("dockerLogContainer").innerHTML = state.containers
    .map((container) => `<option value="${escapeHtml(container.id)}">${escapeHtml(container.name)}</option>`)
    .join("");
  if (current && state.containers.some((container) => container.id === current)) {
    $("dockerLogContainer").value = current;
  }
}

function renderServices() {
  const term = $("serviceFilter").value.trim().toLowerCase();
  const rows = state.services.filter((svc) => JSON.stringify(svc).toLowerCase().includes(term));
  $("services").innerHTML = rows
    .map(
      (svc) => `
        <tr>
          <td>${svc.proto}/${svc.family}</td>
          <td>${escapeHtml(svc.address)}</td>
          <td>${svc.port}</td>
          <td>${svc.pid || "-"}</td>
          <td class="command" title="${escapeHtml(svc.command)}">${escapeHtml(svc.command)}</td>
        </tr>
      `,
    )
    .join("");
}

function renderEvents() {
  $("events").innerHTML =
    state.events
      .map(
        (event) => `
          <div class="event">
            <strong class="status-${escapeHtml(event.status)}">${escapeHtml(event.source)} · ${escapeHtml(event.kind)}</strong>
            <small>${escapeHtml(event.status)} · ${new Date(event.created_at).toLocaleString()}</small>
            <small>${escapeHtml(event.message || JSON.stringify(event.payload))}</small>
          </div>
        `,
      )
      .join("") || '<div class="event"><small>还没有上报结果</small></div>';
}

async function loadDockerLogs() {
  const selected = $("dockerLogContainer").value;
  if (!selected) {
    $("dockerLogs").textContent = "没有可选容器";
    return;
  }
  const data = await api(`/api/docker/${encodeURIComponent(selected)}/logs?tail=200`);
  $("dockerLogs").textContent = data.available ? data.lines.join("\n") : `Docker 不可用：${data.error}`;
}

async function loadLogs() {
  const selected = $("logFiles").value;
  if (!selected) {
    $("logs").textContent = "没有可读日志文件";
    return;
  }
  const data = await api(`/api/logs?file=${encodeURIComponent(selected)}&lines=200`);
  $("logs").textContent = data.lines.join("\n");
}

async function loadLogFiles() {
  const data = await api("/api/log-files");
  $("logFiles").innerHTML = data.files.map((file) => `<option value="${escapeHtml(file)}">${escapeHtml(file)}</option>`).join("");
  await loadLogs();
}

async function refresh() {
  try {
    const [overview, services, traffic, dockerState, events] = await Promise.all([
      api("/api/overview"),
      api("/api/services"),
      api("/api/traffic"),
      api("/api/docker"),
      api("/api/events?limit=80"),
    ]);
    state.overview = overview;
    state.services = services.services;
    state.traffic = traffic.ports || [];
    state.trafficStatus = traffic.status || null;
    state.containers = dockerState.containers || [];
    state.events = events.events;
    renderOverview();
    renderTraffic();
    renderContainers();
    renderServices();
    renderEvents();
  } catch (err) {
    $("subtitle").textContent = `连接失败：${err.message}`;
  }
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

$("token").value = state.token;
$("saveToken").addEventListener("click", () => {
  state.token = $("token").value.trim();
  localStorage.setItem("monitorToken", state.token);
  refresh();
  loadLogFiles();
});
$("refresh").addEventListener("click", () => {
  refresh();
  loadLogs();
});
$("serviceFilter").addEventListener("input", renderServices);
$("trafficFilter").addEventListener("input", renderTraffic);
$("dockerFilter").addEventListener("input", renderContainers);
$("logFiles").addEventListener("change", loadLogs);
$("dockerLogContainer").addEventListener("change", loadDockerLogs);

refresh();
loadLogFiles().catch(() => {
  $("logs").textContent = "日志目录不可读或需要 Token";
});
setInterval(loadDockerLogs, 15_000);
setInterval(refresh, 10_000);

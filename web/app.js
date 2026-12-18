"use strict";
const $ = (id) => document.getElementById(id);
const decimal = new Intl.NumberFormat("zh-CN",{maximumFractionDigits:2});
const fmtNumber = new Intl.NumberFormat("zh-CN");
const shortTime = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
const fullTime = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
const state = {
  hours: 24, range: null, page: 1, rank: "application", sort: "recent", direction: "desc",
  application: "", request: 0, data: null, chart: {}, router:false, expanded:false, routerSort:'total', reverse:false, paused:false,
};
const appName = (label) => label === "@unidentified" ? "未识别应用" : label;
const ranks = ["application", "device", "node"];
const time = (seconds, formatter = fullTime) => formatter.format(new Date(seconds * 1000));
const deviceName = (ip) => state.data?.aliases[ip] || ip;
const deviceType = (ip) => state.data?.device_types[ip] || "";
const sourceAddress = (ip) => ip === "@mihomo" || ip === "未知" ? "" : ip;
const exitName = (node) => ({ DIRECT: "直连", REJECT: "拦截", REJECT_DROP: "丢弃" })[node] || node;

function bytes(value) {
  if (value < 1024) return value + " B";
  const index = Math.min(4, Math.floor(Math.log(value) / Math.log(1024)));
  return decimal.format(value / 1024 ** index) +
    " " + ["B", "KiB", "MiB", "GiB", "TiB"][index];
}

function duration(seconds) {
  seconds = Math.max(0, Math.round(seconds));
  if (seconds >= 3600) return Math.floor(seconds / 3600) + " 小时 " + Math.floor(seconds % 3600 / 60) + " 分";
  if (seconds >= 60) return Math.floor(seconds / 60) + " 分 " + seconds % 60 + " 秒";
  return seconds + " 秒";
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function populate(id, list, all, label, value = $(id).value) {
  const select = $(id);
  const signature = JSON.stringify(list);
  if (select.dataset.options !== signature || (value && !Array.from(select.options).some((option) => option.value === value))) {
    select.replaceChildren(new Option(all, ""), ...list.map((item) => new Option(label(item), item)));
    if (value && !list.includes(value)) select.append(new Option(label(value), value));
    select.dataset.options = signature;
  }
  select.value = value;
  select.classList.toggle("is-filtered", Boolean(value));
}

function metricCards(values) {
  return values.map(([label, value]) => {
    const div = element("div");
    div.append(element("span", label), element("strong", value));
    return div;
  });
}

function detail(row) {
  $("detail-title").textContent = row.application || row.domain || row.ip || "未知目标";
  const metrics = [
    ["下载", bytes(row.download)], ["上传", bytes(row.upload)],
    ["持续时间", duration(row.last_seen - row.started)],
  ];
  $("detail-metrics").replaceChildren(...metricCards(metrics));
  const fields = [
    ["应用或服务", row.application || "未识别"], ["识别依据", row.application_basis],
    ["设备", deviceName(row.device)], ["设备类型", deviceType(row.device) || "未识别"],
    ["来源 IP", sourceAddress(row.source_ip || row.device)], ["设备识别依据", row.device_basis],
    ["源端口", row.source_port], ["目标域名", row.domain], ["目标 IP / 端口", [row.ip, row.port].filter(Boolean).join(" / ")],
    ["协议 / 入站", [row.protocol.toUpperCase(), row.inbound].filter(Boolean).join(" / ")],
    ["实际出口", exitName(row.node)], ["策略路径", [...row.chain].reverse().map(exitName).join(" → ")],
    ["节点来源", row.providers.join(" → ")], ["命中规则", row.rule], ["进程", row.process],
    ["连接 ID", row.id], ["开始", time(row.started)], ["首次采到", time(row.first_seen)],
    ["最后观测", time(row.last_seen)], ["状态", row.ended == null ? "进行中" : "已结束（最后观测时间）"],
  ];
  $("detail-fields").replaceChildren(...fields.flatMap(([label, value]) => [
    element("dt", label), element("dd", value || "未提供"),
  ]));
  $("details").showModal();
}

function renderRows(data) {
  const rows = data.rows.map((row) => {
    const tr = element("tr");
    const target = element("td");
    const host = row.domain || row.ip || "未知目标";
    const link = element("button", row.application || host);
    link.type = "button";
    link.title = [row.application, host, row.application_basis].filter(Boolean).join(" · ");
    link.addEventListener("click", () => detail(row));
    const subtitle = [row.application && host, row.protocol.toUpperCase(),
      row.port ? "端口 " + row.port : "", time(row.started, shortTime)].filter(Boolean).join(" · ");
    const note = element("small", subtitle);
    note.title = subtitle;
    target.append(link, note);
    const device = element("td", deviceName(row.device));
    const source = sourceAddress(row.source_ip || row.device);
    if (row.device_basis) device.title = row.device_basis;
    const deviceSubtitle = [deviceType(row.device), source !== deviceName(row.device) ? source : ""].filter(Boolean);
    if (deviceSubtitle.length) device.append(element("small", deviceSubtitle.join(" · ")));
    const exit = element("td", exitName(row.node));
    exit.title = row.node;
    const status = element("td");
    status.append(element("span", row.ended == null ? "进行中" : "已结束",
      row.ended == null ? "status" : "status quiet"));
    tr.append(target, device, exit, element("td", duration(row.last_seen - row.started)),
      element("td", bytes(row.download), "numeric"), element("td", bytes(row.upload), "numeric"), status);
    return tr;
  });
  if (!rows.length) {
    const row = element("tr");
    const cell = element("td", "这个范围内没有符合条件的连接", "empty");
    cell.colSpan = 7;
    row.append(cell);
    rows.push(row);
  }
  $("rows").replaceChildren(...rows);
  $("count").textContent = fmtNumber.format(data.total) + " 条连接";
  const pages = Math.max(1, Math.ceil(data.total / 50));
  state.page = data.page;
  $("pages").textContent = "第 " + data.page + " / " + pages + " 页";
  $("prev").disabled = data.page === 1;
  $("next").disabled = data.page === pages;
}

function showApplication(application, reveal = false) {
  state.application = application;
  if (reveal) {
    for (const field of ["node", "state", "query"]) $(field).value = "";
  }
  reset(reveal);
}

function applicationCoverage(data) {
  const since = data.app_tracking_since;
  if (!since || data.to <= since) return "所选时段还没有按应用记录的流量";
  if (data.from < since) return "应用流量从 " + time(since) + " 开始统计";
  return "";
}

function renderRanks() {
  const router = state.router && state.data?.main_router?.devices && state.data.main_router;
  const all = router ? router.devices : state.data?.rankings?.[state.rank] || [];
  const results = state.expanded ? all : all.slice(0,5);
  $("more").hidden = all.length<=5;
  $("more").textContent = state.expanded ? "收起 ↑" : "展开其余 " + (all.length-5) + " 项 ↓";
  const largest = results[0] ? results[0].upload + results[0].download : 1;
  const isApplication = !router && state.rank === "application";
  ranks.forEach((rank) => $("rank-" + rank).setAttribute("aria-pressed", String(state.rank === rank)));
  $("rank-filter").hidden = !isApplication;
  $("app-coverage").textContent = isApplication && state.data ? applicationCoverage(state.data) : "";
  $("rankings").replaceChildren(...results.map((row,index) => {
    const li = element("li");
    const button = element("button", null, "rank-label");
    button.type = "button";
    const label = router ? deviceLabel(row) : { application: appName, device: deviceName, node: exitName }[state.rank](row.label);
    const badge = element("span", Array.from(label)[0]?.toUpperCase() || "?", "badge");
    badge.setAttribute("aria-hidden","true");
    badge.dataset.tone = String(index%5);
    const caption = element("span", label);
    if (!router && state.rank === "device" && row.attribution) {
      caption.append(element("small", row.attribution, "rank-attribution"));
    }
    button.append(badge, caption, element("strong", bytes(row.upload + row.download)));
    button.title = [label, row.attribution, router ? "查看设备" : isApplication ? "查看应用用量与连接" : "筛选连接"].filter(Boolean).join(" · ");
    if (isApplication) {
      button.setAttribute("aria-controls", "app-detail");
      button.classList.toggle("rank-selected", state.application === row.label);
    }
    button.addEventListener("click", () => {
      if(router){
        const tr = $("device-"+index);
        document.querySelector(".highlight")?.classList.remove("highlight");
        tr.classList.add("highlight");
        tr.scrollIntoView({block:"center"});
      } else if (isApplication) {
        showApplication(row.label, true);
      } else {
        $(state.rank).value = row.label;
        reset();
        $("connections").scrollIntoView({block:"start"});
      }
    });
    const bar = element("progress");
    bar.value = row.upload + row.download;
    bar.max = largest;
    bar.setAttribute("aria-label", label + "的流量");
    button.append(bar);
    li.append(button);
    return li;
  }));
  if (!results.length) $("rankings").append(element("li", "所选范围内还没有统计记录", "rank-empty"));
}

function renderApplication(data) {
  const app = data.application_detail;
  $("app-detail").hidden = !app;
  if (!app) return;
  $("app-title").textContent = appName(app.application);
  const device = $("device").value;
  const coverage = applicationCoverage(data);
  $("app-scope").textContent = [device ? deviceName(device) : "全部设备",
    time(data.from) + " 至 " + time(data.to), coverage].filter(Boolean).join(" · ");
  $("app-metrics").replaceChildren(...metricCards([
    ["总流量", bytes(app.upload + app.download)], ["下载", bytes(app.download)], ["上传", bytes(app.upload)],
  ]));
  $("app-nodes").replaceChildren(...app.nodes.map((row) => {
    const item = element("li");
    const button = element("button", null, "app-node");
    button.type = "button";
    button.setAttribute("aria-pressed", String($("node").value === row.node));
    button.append(
      element("span", exitName(row.node)),
      element("small", "下载 " + bytes(row.download) + " · 上传 " + bytes(row.upload)),
      element("strong", bytes(row.download + row.upload)),
    );
    button.addEventListener("click", () => {
      $("node").value = $("node").value === row.node ? "" : row.node;
      reset();
    });
    item.append(button);
    return item;
  }));
  if (!app.nodes.length) $("app-nodes").append(element("li", "所选时段没有按应用记录的出口用量", "rank-empty"));
}

function renderFilters() {
  const numericSort = state.sort !== "recent";
  $("clear-filters").hidden = !(
    state.application || numericSort || ["device", "node", "state", "query"].some((id) => $(id).value)
  );
  $("state").classList.toggle("is-filtered", Boolean($("state").value));
  document.querySelectorAll("[data-sort]").forEach((button) => {
    const active = button.dataset.sort === state.sort;
    const column = button.closest("th");
    if (active) column.setAttribute("aria-sort", state.direction === "desc" ? "descending" : "ascending");
    else column.removeAttribute("aria-sort");
    button.querySelector("span").textContent = active ? (state.direction === "desc" ? "↓" : "↑") : "↕";
  });
}

function chart() {
  const data = state.data;
  if (!data) return;
  const canvas = $("timeline"), width = canvas.clientWidth, height = canvas.clientHeight;
  if (!width || !height) return;
  const source = data.main_router?.timeline && !data.timeline ? data.main_router : data;
  const {step} = data;
  const start = Math.floor(data.from / step) * step;
  const last = Math.max(start, Math.floor((data.to - 1) / step) * step);
  const series = source.timeline || [];
  const key = JSON.stringify([start, last, step, width, height, state.router, document.documentElement.className, series]);
  if (key === state.chart.key) return;
  const ticks = new Map(series.map(row => [row.bucket, row]));
  const points = [];
  for (let t = start; t <= last; t += step) points.push(ticks.get(t) || {bucket:t, download:0, upload:0});
  const ratio = Math.min(2, window.devicePixelRatio || 1);
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d"), styles = getComputedStyle(canvas);
  const color = name => styles.getPropertyValue("--" + name).trim();
  ctx.scale(ratio, ratio);
  const high = points.reduce((a,b) => a.download+a.upload >= b.download+b.upload ? a : b);
  const max = Math.max(1024, ...points.map(p => Math.max(p.download,p.upload)));
  const unit = 1024 ** Math.floor(Math.log(max)/Math.log(1024));
  const scale = 10 ** Math.floor(Math.log10(max/unit));
  const peak = Math.ceil(max/unit/scale*2)/2*scale*unit;
  const left = width < 450 ? 56 : 66, base = height-29, right = width-10, top = 12;
  const stride = (right-left)/Math.max(1,points.length-1);
  const x = i => left + i*stride;
  const y = v => base - v/peak*(base-top);
  ctx.font = "11px system-ui";
  ctx.fillStyle = color("muted");
  ctx.textAlign = "right";
  ctx.strokeStyle = color("line");
  ctx.setLineDash([3,4]);
  for(let i=0;i<=4;i++){
    const n = peak*i/4;
    ctx.fillText(i ? bytes(Math.round(n)) : "0", left-9, y(n)+4, left-10);
    ctx.beginPath(); ctx.moveTo(left,y(n)); ctx.lineTo(right,y(n)); ctx.stroke();
  }
  ctx.setLineDash([]);
  const segments = Math.min(points.length-1, width<420 ? 3 : 5);
  for(let i=0;i<=segments;i++){
    const j = Math.round(i*(points.length-1)/(segments||1));
    ctx.textAlign = i===segments ? "right" : (i ? "center" : "left");
    const date = new Date(points[j].bucket*1000);
    const stamp = step<3600 ? time(points[j].bucket,shortTime) : (date.getMonth()+1)+"/"+date.getDate()+" "+time(points[j].bucket,shortTime);
    ctx.fillText(stamp,x(j),height-5, (right-left)/(segments+1));
  }
  for(const [field, tone] of [["download","down"],["upload","up"]]){
    const line = color(tone);
    ctx.strokeStyle = line;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.beginPath();
    ctx.moveTo(left,y(points[0][field]));
    for(let i=1;i<points.length;i++){
      const mid = (x(i-1)+x(i))/2;
      ctx.bezierCurveTo(mid,y(points[i-1][field]),mid,y(points[i][field]),x(i),y(points[i][field]));
    }
    if(points.length===1) ctx.lineTo(right,y(points[0][field]));
    ctx.stroke();
    ctx.lineTo(right,base); ctx.lineTo(left,base); ctx.closePath();
    const fill = ctx.createLinearGradient(0,top,0,base);
    fill.addColorStop(0,line+"55");fill.addColorStop(1,line+"03");
    ctx.fillStyle = fill;ctx.fill();
  }
  $("trend-label").textContent = high.upload+high.download ?
    "峰值时段　" + time(high.bucket).slice(0,-3) + "　↓ " + bytes(high.download) + "　↑ " + bytes(high.upload) :
    "所选时段暂无流量记录";
  state.chart = { key, points, left, stride, index:points.length-1 };
  hidePoint();
}

function inspectPoint(index){
  if(!state.chart.points) return;
  const {points, left, stride} = state.chart;
  const i = state.chart.index = Math.min(points.length-1, Math.max(0,index));
  const tip = $("tooltip"), point = points[i];
  tip.textContent = time(point.bucket).slice(0,-3)+"\n↓ 下载　"+bytes(point.download)+"\n↑ 上传　"+bytes(point.upload);
  tip.hidden = false;
  const x = left+stride*i;
  tip.style.left = Math.max(0,x + tip.offsetWidth + 14 < $("timeline").clientWidth ? x+10 : x-tip.offsetWidth-10)+"px";
  tip.style.top = "8px";
  $("cursor").hidden = false;
  $("cursor").style.left = x+"px";
}
function hidePoint(){ $("tooltip").hidden = $("cursor").hidden = true; }
$("timeline").addEventListener("pointermove", e => inspectPoint(Math.round((e.offsetX-state.chart.left)/state.chart.stride)));
$("timeline").addEventListener("pointerleave",hidePoint);
$("timeline").addEventListener("blur",hidePoint);
$("timeline").addEventListener("keydown", e => {
  if (e.key==="Escape") hidePoint();
  if (e.key==="ArrowLeft" || e.key==="ArrowRight") {
    e.preventDefault();
    inspectPoint(state.chart.index + (e.key==="ArrowLeft" ? -1 : 1));
  }
});
new ResizeObserver(chart).observe($("timeline"));


function notice(message = "") {
  $("error").hidden = !message;
  $("error").textContent = message;
}

function metric(id, value) {
  const [number, unit] = bytes(value).split(" ");
  $(id).replaceChildren(number,element("small",unit));
}

function deviceLabel(d){ return state.data.aliases[d.ip] || d.label; }
function renderMainRouter(router) {
  $("main-router-state").textContent = router.status.error ||
    (router.status.last_ok ? "更新于 " + time(router.status.last_ok) : "等待首次采集");
  const field = state.routerSort;
  const value = d => field==="total" ? d.upload+d.download : d[field];
  document.querySelectorAll("[data-router-sort]").forEach(button => {
    const active = button.dataset.routerSort===field;
    button.querySelector("span").textContent = active ? (state.reverse ? "↑":"↓") : "↕";
    if(active) button.closest("th").setAttribute("aria-sort",state.reverse?"ascending":"descending");
    else button.closest("th").removeAttribute("aria-sort");
  });
  const devices = router.devices.map((d,i)=>({...d,i})).sort((a,b)=>(value(b)-value(a))*(state.reverse?-1:1));
  $("main-router-rows").replaceChildren(...devices.map(device => {
    const row = element("tr");
    const label = element("td",deviceLabel(device));
    label.append(element("small",device.ip,"mobile-ip"));
    row.id = "device-"+device.i;
    row.append(label,element("td",device.ip||"—"),element("td",bytes(device.download),"numeric"),
      element("td",bytes(device.upload),"numeric"),element("td",bytes(device.download+device.upload),"numeric"));
    return row;
  }));
}
function paint(data) {
  const router = state.router && data.main_router;
  $("router-tab").hidden = !data.main_router;
  $("mihomo-tab").setAttribute("aria-pressed",String(!router));
  $("router-tab").setAttribute("aria-pressed",String(!!router));
  $("main-router").hidden = !router;
  $("connections").hidden = $("notes").hidden = !!router;
  $("app-detail").hidden = true;
  $("source-title").textContent = router ? "主路由概览" : "流量概览";
  $("scope").textContent = router ? "小米主路由独立计量 · 与 Mihomo 可能重叠，不相加" : "Mihomo 可见流量 · 含直连与代理";
  $("total-label").textContent = router ? "主路由总流量" : "Mihomo 总流量";
  $("live-label").textContent = router ? "记录设备" : "当前连接";
  $("rank-title").textContent = router ? "设备排行" : "流量排行";
  document.querySelector(".rank-switch").hidden = !!router;
  const status = router ? router.status : data.status;
  const online = status.last_ok && Date.now()/1000-status.last_ok < (router?65:Math.max(12,data.interval*3)) && !status.error;
  $("health").textContent = online ? "采集中" : "采集未就绪";
  $("health").classList.toggle("waiting", !online);
  $("updated").textContent = status.last_ok ? "更新于 " + time(status.last_ok).slice(-8) : "";
  notice(status.error || (!online ? "正在等待采集数据，可先查看历史记录。" : ""));
  const totals = router || data.totals;
  metric("total",totals.download+totals.upload);
  metric("download",totals.download);
  metric("upload",totals.upload);
  $("active").textContent = fmtNumber.format(router?router.devices.length:data.active);
  $("granularity").textContent = "每 " + (data.step===60 ? "1 分钟" : data.step===300 ? "5 分钟" : "1 小时") + "汇总";
  renderRanks();
  chart();
  if(router) renderMainRouter(router);
}


async function refresh(reveal = false) {
  const request = ++state.request;
  state.busy = true;
  state.controller?.abort();
  state.controller = new AbortController();
  const params = new URLSearchParams({
    hours: state.hours, page: state.page, device: $("device").value, node: $("node").value,
    q: $("query").value.trim(), status: $("state").value, application: state.application,
    sort: state.sort, direction: state.direction,
  });
  if (state.range) {
    params.set("from", state.range.from);
    params.set("to", state.range.to);
  }
  try {
    params.set("source",state.router ? "router" : "mihomo");
    const response = await fetch("/api/dashboard?" + params,{signal:state.controller.signal});
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    if (request !== state.request) return;
    state.data = data;
    if (!data.main_router) state.router = false;
    paint(data);
    if (state.router) { state.routerRefreshed=Date.now(); return; }
    $("retention").textContent = " 历史保留 " + data.retention_days + " 天。";
    populate("device", data.options.device, "全部设备", deviceName);
    populate("rank-device-filter", data.options.device, "全部设备", deviceName, $("device").value);
    const nodes = [...new Set([...data.options.node, ...(data.application_detail?.nodes || []).map((row) => row.node)])];
    populate("node", nodes, "全部出口", exitName);
    const apps = [...new Set([...data.options.application, ...data.rows.map((row) => row.application).filter(Boolean)])]
      .sort((a, b) => appName(a).localeCompare(appName(b), "zh-CN"));
    populate("application", apps, "全部应用", appName, state.application);
    renderApplication(data);
    renderFilters();
    state.page = data.page;
    const rowKey = JSON.stringify([data.total,data.page,data.rows,data.aliases]);
    if (rowKey!==state.rowKey) {
      renderRows(data);
      state.rowKey = rowKey;
    }
    if (reveal && data.application_detail) {
      $("app-title").focus({ preventScroll: true });
      $("app-detail").scrollIntoView({ block: "start", behavior: "smooth" });
    }
  } catch (error) {
    if (request === state.request) {
      state.router = !$("main-router").hidden;
      notice("网页暂时无法读取统计数据（" + error.message + "）");
    }
  } finally {
    if(request===state.request) state.busy = false;
  }
}

function reset(reveal = false) { state.page = 1; refresh(reveal === true); }

function markTime() {
  document.querySelectorAll("[data-hours]").forEach((button) => {
    button.setAttribute("aria-pressed", String(!state.range && Number(button.dataset.hours) === state.hours));
  });
  $("custom-time").setAttribute("aria-pressed", String(Boolean(state.range)));
}

function localDate(seconds) {
  const date = new Date(seconds * 1000);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

$("custom-time").addEventListener("click", () => {
  const form = $("custom-range");
  if (form.hidden) {
    const now = Math.floor(Date.now() / 1000);
    $("range-start").value = localDate(state.range?.from ?? (now - state.hours * 3600));
    $("range-end").value = localDate(state.range?.to ?? now);
    $("range-error").textContent = "";
  }
  form.hidden = !form.hidden;
  $("custom-time").setAttribute("aria-expanded", String(!form.hidden));
  if (!form.hidden) $("range-start").focus();
});
$("custom-range").addEventListener("submit", (event) => {
  event.preventDefault();
  const from = new Date($("range-start").value).getTime() / 1000;
  const to = new Date($("range-end").value).getTime() / 1000;
  const now = Date.now() / 1000;
  if (!(from < to && to <= now)) {
    $("range-error").textContent = "请选择有效的起止时间，结束时间不能晚于现在。";
    return;
  }
  if (from < now - (state.data?.retention_days || 14) * 86400 - 60) {
    $("range-error").textContent = "开始时间超出历史保留范围。";
    return;
  }
  state.range = { from, to };
  $("range-error").textContent = "";
  markTime();
  reset();
});
document.querySelectorAll("[data-hours]").forEach((button) => {
  button.addEventListener("click", () => {
    state.hours = Number(button.dataset.hours);
    state.range = null;
    $("custom-range").hidden = true;
    $("custom-time").setAttribute("aria-expanded", "false");
    markTime();
    reset();
  });
});
["device", "node", "state"].forEach((id) => $(id).addEventListener("change", reset));
$("application").addEventListener("change", () => showApplication($("application").value));
$("rank-device-filter").addEventListener("change", () => {
  $("device").value = $("rank-device-filter").value;
  reset();
});
$("close-app").addEventListener("click", () => showApplication(""));
$("clear-filters").addEventListener("click", () => {
  for (const id of ["device", "node", "state", "query"]) $(id).value = "";
  state.sort = "recent";
  state.direction = "desc";
  showApplication("");
});
document.querySelectorAll("[data-sort]").forEach((button) => {
  button.addEventListener("click", () => {
    state.direction = state.sort === button.dataset.sort && state.direction === "desc" ? "asc" : "desc";
    state.sort = button.dataset.sort;
    reset();
  });
});
let searchDelay;
$("query").addEventListener("input", () => {
  clearTimeout(searchDelay);
  searchDelay = setTimeout(reset, 250);
});
ranks.forEach((rank) => {
  $("rank-" + rank).addEventListener("click", () => { state.rank = rank; state.expanded = false; renderRanks(); });
});
$("prev").addEventListener("click", () => { state.page--; refresh(); });
$("next").addEventListener("click", () => { state.page++; refresh(); });
$("more").addEventListener("click",()=>{state.expanded=!state.expanded;renderRanks()});
for(const id of ["mihomo-tab","router-tab"]){
  $(id).addEventListener("click",()=>{
    state.router=id==="router-tab";
    state.expanded=false;
    refresh();
  });
}
document.querySelectorAll("[data-router-sort]").forEach(button=>button.addEventListener("click",()=>{
  state.reverse=state.routerSort===button.dataset.routerSort && !state.reverse;
  state.routerSort=button.dataset.routerSort;
  renderMainRouter(state.data.main_router);
}));
try {document.documentElement.classList.toggle("light",localStorage.getItem("flow-theme")==="light");} catch {}
$("theme").addEventListener("click",()=>{
  const light=document.documentElement.classList.toggle("light");
  try{localStorage.setItem("flow-theme",light?"light":"dark");}catch{}
  chart();
});
$("pause").addEventListener("click",()=>{
  state.paused=!state.paused;
  $("pause").setAttribute("aria-pressed",String(state.paused));
  $("pause").title=state.paused?"恢复页面刷新":"暂停页面刷新";
  $("pause").setAttribute("aria-label",$("pause").title);
  $("pause").querySelector("path").setAttribute("d",state.paused?"M7 4v16l12-8z":"M8 5v14M16 5v14");
  if(!state.paused)refresh();
});
function poll(){
  if(!state.busy && !state.paused && !document.hidden && !$("details").open &&
     !document.activeElement.closest("select, #rankings, #app-nodes, #rows")) refresh();
}
document.addEventListener("visibilitychange",poll);
refresh();
setInterval(()=>{ if(!state.router || Date.now()-state.routerRefreshed>=19000) poll(); },5000);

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
const shortDateTime = new Intl.DateTimeFormat("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });
const clockTime = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
function startTime(seconds) {
  const date = new Date(seconds * 1000);
  const now = new Date();
  const sameDay = date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
  return (sameDay ? clockTime : shortDateTime).format(date);
}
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
      row.port ? "端口 " + row.port : ""].filter(Boolean).join(" · ");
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
    const startedCell = element("td", startTime(row.started), "started-time");
    startedCell.title = time(row.started);
    const status = element("td");
    status.append(element("span", row.ended == null ? "进行中" : "已结束",
      row.ended == null ? "status" : "status quiet"));
    tr.append(target, device, exit, startedCell, element("td", duration(row.last_seen - row.started)),
      element("td", bytes(row.download), "numeric"), element("td", bytes(row.upload), "numeric"), status);
    return tr;
  });
  if (!rows.length) {
    const row = element("tr");
    const cell = element("td", "这个范围内没有符合条件的连接", "empty");
    cell.colSpan = 8;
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

const routeLabels = [["proxy", "代理"], ["direct", "直连"], ["other", "其他"]];

function appendDeviceRoutes(button, routes, largest) {
  const values = element("span", null, "device-routes");
  const bar = element("span", null, "device-bar");
  bar.setAttribute("aria-hidden", "true");
  for (const [key, label] of routeLabels) {
    if (key === "other" && !routes[key]) continue;
    values.append(element("span", label + " " + bytes(routes[key]), "route-" + key));
    const segment = element("span", null, "route-" + key);
    segment.style.width = (routes[key] / Math.max(1, largest) * 100) + "%";
    bar.append(segment);
  }
  button.append(values, bar);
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
    if (!router && state.rank === "device" && row.routes) {
      appendDeviceRoutes(button, row.routes, largest);
    } else {
      const bar = element("progress");
      bar.value = row.upload + row.download;
      bar.max = largest;
      bar.setAttribute("aria-label", label + "的流量");
      button.append(bar);
    }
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
function renderRoutes(routes, total) {
  const box = $("routes");
  box.hidden = !routes;
  if (!routes) return;
  const items = [];
  for (const [key, label] of routeLabels) {
    const value = routes[key];
    if (key === "other" && !value) continue;
    const item = element("div", null, "route-" + key);
    const share = total ? value / total * 100 : 0;
    const percent = share > 0 && share < 0.1 ? "<0.1" :
      share > 99.9 && share < 100 ? ">99.9" : Number(share.toFixed(1));
    item.append(element("span", label), element("strong", bytes(value)), element("small", percent + "%"));
    if (key === "other") item.title = "出口未知、拦截或未转发";
    items.push(item);
  }
  box.replaceChildren(...items);
}

function renderGcpEgress(gcp, hiddenByRouter) {
  const box = $("gcp-egress");
  const servers = gcp && Array.isArray(gcp.servers) ? gcp.servers : [];
  if (hiddenByRouter || !servers.length) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const codeOf = (id) => id === "us" ? "US" : id === "tw" ? "TW" : "GCP";
  const statusInfo = (srv) => {
    if (srv.status === "tripped") return ["已熔断", "status danger"];
    if (srv.status === "warn") return ["≥80% 预警", "status waiting"];
    if (srv.status === "offline" || srv.online === false) return ["离线", "status quiet"];
    return ["正常", "status"];
  };
  const cards = servers.map((srv) => {
    const status = srv.status || (srv.online === false ? "offline" : "ok");
    const card = element("article", null, "panel gcp-card");
    card.dataset.status = status;

    const head = element("div", null, "gcp-head");
    const titleGroup = element("div", null, "gcp-title-group");
    const badge = element("span", codeOf(srv.id), "gcp-badge");
    badge.dataset.region = srv.id || "gcp";
    badge.setAttribute("aria-hidden", "true");
    const titleWrap = element("div", null, "gcp-title-wrap");
    const label = (srv.name || srv.host) + (srv.region ? " · " + srv.region : "");
    titleWrap.append(
      element("h2", label),
      element("p", [srv.role, srv.ip].filter(Boolean).join(" · ")),
    );
    titleGroup.append(badge, titleWrap);
    const [badgeText, badgeClass] = statusInfo(srv);
    head.append(titleGroup, element("span", badgeText, badgeClass));

    const remSoft = Number(srv.remaining_soft_gib ?? 0);
    const remFree = Number(srv.remaining_free_gib ?? 0);
    const softMax = Number(srv.soft_gib ?? 180);
    const freeMax = Number(srv.free_gib ?? 200);
    const txGib = Number(srv.tx_gib ?? 0);

    const remaining = element("div", null, "gcp-remaining");
    const mainVal = element("strong");
    const period = srv.period;
    const range = state.range ? "自定义" : state.hours === 168 ? "7 天" : state.hours + " 小时";
    const caption = element("div", null, "gcp-remaining-meta");
    if (period?.seconds) {
      const [amount, unit] = bytes(period.tx).split(" ");
      mainVal.append(amount, element("small", unit));
      caption.append(element("span", range + " 出站"), element("span", "入站 " + bytes(period.rx)));
    } else {
      mainVal.append("—");
      caption.append(element("span", range + " · 暂无完整采样"));
    }
    remaining.append(mainVal, caption);

    const bar = document.createElement("progress");
    bar.className = "gcp-progress";
    bar.max = Math.max(1, softMax);
    bar.value = Math.max(0, Math.min(softMax, txGib));
    bar.setAttribute("aria-label", (srv.name || srv.host) + " 月度出站进度");

    const meta = element("div", null, "gcp-meta");
    const ts = srv.checked_at || srv.vnstat_updated;
    meta.append(
      element("span", "本月出站 " + bytes(Number(srv.tx_bytes || 0)) + " / " + softMax.toFixed(0) + " GiB"),
      element("span", "软限剩余 " + remSoft.toFixed(2) + " GiB"),
      element("span", "免费剩余 " + remFree.toFixed(2) + " / " + freeMax + " GiB"),
      element("span", ts ? "更新于 " + time(ts, shortTime) : "等待采集"),
    );
    card.append(head, remaining);
    if (period?.seconds) {
      const coverage = time(period.first, shortDateTime) + " – " + time(period.last, shortDateTime);
      const note = period.partial ? "部分覆盖 · " : "";
      const gap = period.seconds < period.last-period.first ? " · 有缺口" : "";
      card.append(element("p", note + coverage + gap, "gcp-coverage"));
    }
    card.append(bar, meta);
    if (srv.error) {
      card.append(element("p", "采集提示：" + srv.error, "gcp-error"));
    }
    return card;
  });
  box.replaceChildren(...cards);
  box.hidden = false;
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
  renderRoutes(router ? null : data.routes, totals.download + totals.upload);
  metric("download",totals.download);
  metric("upload",totals.upload);
  $("active").textContent = fmtNumber.format(router?router.devices.length:data.active);
  $("granularity").textContent = "每 " + (data.step===60 ? "1 分钟" : data.step===300 ? "5 分钟" : "1 小时") + "汇总";
  renderGcpEgress(data.gcp_egress, Boolean(router));
  renderRanks();
  chart();
  if(router) renderMainRouter(router);
}


// Keep the three default views in memory only. Filtered requests never reuse them.
const presets = new Map();
let presetsUpdated = 0;
function rememberDashboard(data) {
  const now = Date.now();
  if (data.presets) {
    for (const [h, snapshot] of Object.entries(data.presets)) {
      presets.set(Number(h), {data:snapshot, at:now});
    }
    delete data.presets;
    presetsUpdated = now;
  }
  presets.set(state.hours, {data, at:now});
}

function showDashboard(data, reveal) {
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
    if (state.ai) {
      const res = await fetch("/api/ai", {signal:state.controller.signal});
      if(!res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();
      if(request === state.request) renderAI(data);
      return;
    }
    params.set("source",state.router ? "router" : "mihomo");
    const simple = !state.router && !state.range && state.page === 1 &&
      state.sort === "recent" && state.direction === "desc" &&
      !["device","node","q","status","application"].some(key => params.get(key));
    if (simple) {
      const cached = presets.get(state.hours);
      if (cached && Date.now()-cached.at < 30000 && cached.data !== state.data) {
        showDashboard(cached.data, false);
        $("scope").textContent = "正在更新所选时段…";
      }
      if (Date.now()-presetsUpdated > 15000) params.set("presets","1");
    }
    const response = await fetch("/api/dashboard?" + params,{
      signal:AbortSignal.any([state.controller.signal,AbortSignal.timeout(12000)])
    });
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    if (request !== state.request) return;
    if (simple) rememberDashboard(data);
    showDashboard(data, reveal);
  } catch (error) {
    if (request === state.request) {
      if (state.ai) {
        $("ai-warning").textContent = "读取节点数据失败，稍后重试";
        $("ai-warning").hidden = false;
        $("health").textContent = "连接中断";
        $("health").classList.add("waiting");
        return;
      }
      state.router = !$("main-router").hidden;
      $("scope").textContent = "更新失败，保留上次统计";
      notice("网页暂时无法读取统计数据（" + error.message + "）");
    }
  } finally {
    if(request===state.request) state.busy = false;
  }
}

function reset(reveal = false) { state.page = 1; refresh(reveal === true); }

function markTime() {
  $("scope").textContent = "正在切换统计时段…";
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
for(const id of ["mihomo-tab","router-tab","ai-tab"]){
  $(id).addEventListener("click",()=>{
    state.ai = id === "ai-tab";
    if(state.ai || location.hash==="#ai") history.replaceState(null,"",state.ai?"#ai":location.pathname);
    $("traffic-view").hidden = state.ai;
    $("ai-view").hidden = !state.ai;
    for(const tab of document.querySelectorAll("nav button")) tab.setAttribute("aria-pressed",String(tab.id===id));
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
  if(!$("ai-picker").open && !$("ai-result").open && !state.aiSaving && !state.busy && !state.paused && !document.hidden && !$("details").open &&
     !document.activeElement.closest("select, #rankings, #app-nodes, #rows")) refresh();
}
document.addEventListener("visibilitychange",poll);
fetch("/api/ai").then(r=>r.json()).then(data=>{
  $("ai-tab").hidden = data.mode === "off";
  if (location.hash === "#ai" && !$("ai-tab").hidden) $("ai-tab").click();
}).catch(()=>{});
function firstPaint() {
  const initial = $("initial-data");
  try {
    const data = initial && JSON.parse(initial.textContent);
    if (data) {
      rememberDashboard(data);
      showDashboard(data, false);
      return;
    }
  } catch (error) {
    console.warn("首屏数据读取失败，重新请求统计", error);
  } finally {
    initial?.remove();
  }
  refresh();
}
firstPaint();
setInterval(()=>{ if(!state.router || Date.now()-state.routerRefreshed>=19000) poll(); },5000);

function aiElement(tag, value, cls) {
  const el=document.createElement(tag);
  if (value != null) el.textContent=value;
  if (cls) el.className=cls;
  return el;
}
function renderAI(data) {
  const disabled=data.mode==="disabled";
  $("ai-control").hidden=typeof data.control!=="boolean";
  const compat=data.anytls;
  $("ai-anytls").hidden=!compat || disabled;
  if(compat && !disabled){
    const picker=$("anytls-toggle"), groups=compat.groups;
    picker.value=compat.mode;
    picker.disabled=!!state.aiSaving || !data.updated || !!data.error;
    const parts=[];
    if(!data.updated || data.error) parts.push("等待核对运行配置");
    else if(compat.mode==="off") parts.push("已关闭，沿用订阅设置");
    else {
      parts.push(compat.eligible+" / "+compat.total+" 个可检测", groups.original.length+" 个原配置可用");
      if(compat.mode==="auto") parts.push("已修复 "+compat.applied+" 个",compat.relaxed+" 个跳过证书校验");
      else parts.push(groups.sni.length+" 个可改 SNI","保留证书校验");
      if(compat.running) parts.push("检测中 "+compat.done+" / "+compat.running);
      if(groups.failed.length+groups.unstable.length) parts.push((groups.failed.length+groups.unstable.length)+" 个待复查");
      if(compat.queued) parts.push("等待合并应用");
      if(compat.warning) parts.push(compat.warning);
    }
    $("anytls-state").textContent=parts.join(" · ");
    const labels={original:"原配置可用",sni:"仅改 SNI 可用",relaxed:"跳过证书校验可用",
      unstable:"结果不稳定",failed:"本模式下均未通过",pending:"待检测"};
    const lines=Object.entries(labels).filter(([k])=>groups[k].length)
      .map(([k,label])=>label+"（"+groups[k].length+"） "+groups[k].join("、"));
    if(compat.last) lines.unshift("最近检测 "+new Date(compat.last*1000).toLocaleString());
    $("anytls-names").textContent=lines.join("\n") || "暂无检测记录";
  }
  $("ai-integration").textContent=data.integration||"";
  $("ai-control-label").textContent=data.can_restore?"OpenClash":"远程选优";
  $("ai-toggle").textContent=disabled?(data.error?"重试恢复":data.can_restore?"开启 Flow 接管":"开启自动选优"):
    data.can_restore?"关闭接管并恢复原配置":"暂停自动选优";
  $("ai-toggle").disabled=!!state.aiSaving;
  $("ai-master").hidden=data.mode!=="auto";
  $("ai-master-label").textContent=data.group||"AI 网站";
  document.querySelector(".ai-pool").hidden=disabled;
  document.querySelector(".ai-events").hidden=data.mode!=="auto";
  const warning=data.error || (disabled?"":!data.updated ? "正在等待首轮检测" :
    Date.now()/1000-data.updated > 150 ? "采集超时，显示上次结果" : "");
  $("ai-warning").hidden=!warning;
  $("ai-warning").textContent=warning;
  $("health").textContent=warning?"等待检测":"检测中";
  $("health").classList.toggle("waiting",!!warning);
  $("updated").textContent=data.updated?"更新于 "+time(data.updated,shortTime):"";
  state.aiData=data;
  if(disabled){
    $("ai-mode").textContent=data.can_restore?"接管已关闭":"选优已暂停";
    $("ai-summary").textContent="已停止测速和自动选优。Flow 继续统计流量。";
    $("health").textContent="已暂停";
    $("ai-services").replaceChildren();
    return;
  }
  const pinned=data.services?.filter(s=>s.pin).length || 0;
  $("ai-mode").textContent=data.mode!=="auto"?"仅观察":data.manual?"统一手动":pinned?pinned+" 项手动":"自动选优";
  $("ai-master-description").textContent=data.master
    ? "全部使用 "+data.master+"。分服务设置已保留。"
    : "默认按服务自动选优。统一指定后，所有 AI 网站都会使用同一个出口。";
  $("ai-master-pick").disabled=data.mode!=="auto" || !data.nodes?.length || !!data.error;
  $("ai-master-pick").textContent=data.manual?"更换统一节点":"统一选节点";
  $("ai-master-auto").hidden=!data.manual || data.mode!=="auto";
  if (!data.nodes) return;
  $("router-tab").hidden=!data.router;
  const online=data.nodes.filter(n=>n.ms).length;
  $("ai-summary").textContent=data.nodes.length+" 个候选 · "+online+" 个基础探测通过 · "+(data.nodes.length-(data.ready||0))+" 个等待检测";
  const scanning=data.scan && data.scan.kind!=="active";
  const progress=$("ai-progress");
  progress.hidden=!scanning;
  if(scanning){
    progress.max=data.scan.total;
    progress.value=data.scan.done;
  }
  const lastFull=data.completed?"上次全量完成 "+time(data.completed):"等待首次全量完成";
  const scanLabel=scanning?(data.scan.kind==="full"?"全量检测":data.scan.kind==="base"?"基础测速":"优选复测")+" "+data.scan.done+" / "+data.scan.total+" 项":"每小时全量 · 每 10 分钟复测前 20";
  $("ai-batch").textContent=scanLabel+" · "+lastFull;
  $("ai-services").replaceChildren(...data.services.map(s=>{
    const card=aiElement("article",null,"panel");
    const header=aiElement("header");
    const status=data.mode==="observe"?"仅检测":data.master?"统一手动":s.pin?"手动固定":s.fallback?"原生回退":"自动";
    header.append(aiElement("h2",s.name),aiElement("span",status,"status"+(s.ms?"":" waiting")));
    const name=aiElement("strong",s.leaf);
    const detail=aiElement("div",null,"ai-detail");
    detail.append(aiElement("b",s.ms?s.ms+" ms":"—"),aiElement("span",s.passed+" / "+data.nodes.length+" 通过"));
    const coverage=aiElement("p","已测 "+s.checked+" · 部分响应 "+(s.partial||0)+" · 未通过 "+(s.checked-s.passed-(s.partial||0))+" · 待测或过期 "+(data.nodes.length-s.checked),"ai-coverage");
    const msg=aiElement("p",data.mode==="observe"?"按服务延迟推荐，不修改路由":s.reason);
    card.append(header,name,detail,coverage,msg);
    if(s.name==="Claude" && s.api_only){
      card.append(aiElement("p",s.api_only+" 个节点仅接口有预期响应，登录页未确认。","ai-caution"));
    }
    if(data.mode==="auto" && !data.master){
      const controls=aiElement("div",null,"ai-controls");
      const pick=aiElement("button",s.pin?"更换节点":"手动选择");
      pick.setAttribute("aria-label",s.name+" "+pick.textContent);
      pick.disabled=!!data.error;
      pick.addEventListener("click",()=>openPicker(s.name));
      controls.append(pick);
      if(s.pin){
        const auto=aiElement("button","恢复自动");
        auto.setAttribute("aria-label",s.name+" 恢复自动");
        auto.addEventListener("click",()=>saveChoice(s.name,s.pin,null));
        controls.append(auto);
      }
      card.append(controls);
    } else if(data.master) {
      card.append(aiElement("p","原设置 · "+(s.pin||"自动选优")));
    }
    return card;
  }));
  $("ai-log").replaceChildren(...data.events.slice(0,10).map(ev=>{
    const item=aiElement("li");
    item.append(aiElement("time",time(ev.at)),aiElement("b",ev.service),
      aiElement("span",ev.before+" → "+ev.after),aiElement("span",ev.reason));
    return item;
  }));
  if(!data.events.length) $("ai-log").append(aiElement("li","暂无切换"));
  renderAINodes();
}
const checkLabels={OpenAI:["ChatGPT 首页","OpenAI 接口"],Gemini:["Gemini 网页"],Claude:["Claude 登录页","Anthropic 接口"]};
const checkErrors={status:"响应状态不符",network:"连接失败",timeout:"请求超时",missing:"未收到检测记录",controller:"检测请求异常"};
const httpCodes={OpenAI:["200","401"],Gemini:["200"],Claude:["200","405"]};
function sampleState(sample){
  if(!sample || sample.fresh===false) return "unknown";
  return sample.ms?"passed":sample.checks.some(Boolean)?"partial":"failed";
}
function sampleText(sample){
  if(!sample) return "待测";
  if(sample.fresh===false) return "已过期";
  if(sample.score) return sample.score+" ms";
  if(sample.checks.some(Boolean)) return sample.checks[0]?"仅网页响应":"仅接口响应";
  return checkErrors[sample.issues?.[0]] || "未通过";
}
function showAIResult(node,service,sample){
  $("ai-result-title").textContent=service+" · "+node.name;
  const body=$("ai-result-body");
  body.replaceChildren(aiElement("p","最近检测 "+time(sample.at)+" · "+sampleText(sample)));
  checkLabels[service].forEach((label,i)=>{
    const row=aiElement("div");
    const result=sample.checks[i];
    row.append(aiElement("span",label+" · 预期 HTTP "+httpCodes[service][i]),
      aiElement("b",result?result+" ms":(checkErrors[sample.issues?.[i]]||"未通过"),result?"ai-pass":"ai-fail"));
    body.append(row);
  });
  body.append(aiElement("p","近期记录（毫秒） "+sample.history.map(x=>x||"×").join("  ·  ")));
  if(service==="Claude" && !sample.checks[0]) body.append(aiElement("p","登录页可能要求浏览器验证。接口有响应也无法证明网页登录可用。"));
  body.append(aiElement("p","仅检查公开入口。探测不携带账号或 API 密钥。只有全部检查符合预期时才计为通过。"));
  $("ai-result").showModal();
}
function renderAINodes() {
  if(!state.aiData) return;
  const q=$("ai-filter").value.trim().toLowerCase(), service=$("ai-sort").value;
  const filter=$("ai-state-filter").value;
  const score=n => (service?n.services[service]?.score:n.ms) || Infinity;
  const rows=state.aiData.nodes.filter(n=>n.name.toLowerCase().includes(q) &&
      (!filter || (service?[service]:Object.keys(checkLabels)).some(s=>sampleState(n.services[s])===filter)))
    .sort((a,b)=>score(a)-score(b)|| (a.ms||Infinity)-(b.ms||Infinity));
  $("ai-count").textContent="显示 "+rows.length+" / "+state.aiData.nodes.length+" 个节点";
  const key=JSON.stringify([q,service,filter,rows]);
  if(state.aiRowKey===key) return;
  state.aiRowKey=key;
  const elements=rows.map(n=>{
    const tr=aiElement("tr");
    const name=aiElement("td",n.name);
    name.title=n.name;
    tr.append(name,aiElement("td",n.ms?n.ms+" ms":n.ready?"未通过":"待测"),
      aiElement("td",n.delays.map(ms=>ms||"×").join("  ·  ")||"—","ai-history"));
    for(const s of Object.keys(checkLabels)){
      const sample=n.services[s], status=sampleState(sample);
      const td=aiElement("td");
      if(sample){
        const button=aiElement("button",sampleText(sample),"ai-sample "+status);
        button.type="button";
        button.setAttribute("aria-label",n.name+" "+s+" "+sampleText(sample)+" 查看探测详情");
        button.title=time(sample.at)+" · "+checkLabels[s].map((label,i)=>label+" "+(sample.checks[i]?sample.checks[i]+" ms":checkErrors[sample.issues?.[i]]||"未通过")).join(" / ");
        button.append(aiElement("small",time(sample.at,shortTime)));
        button.addEventListener("click",()=>showAIResult(n,s,sample));
        td.append(button);
      }else td.append(aiElement("span","待测","ai-muted"));
      tr.append(td);
    }
    return tr;
  });
  if(!elements.length){
    const tr=aiElement("tr"),td=aiElement("td","没有符合条件的节点","empty");
    td.colSpan=6;tr.append(td);elements.push(tr);
  }
  $("ai-rows").replaceChildren(...elements);
}
for(const id of ["ai-filter","ai-sort","ai-state-filter"]){
  $(id).addEventListener(id==="ai-filter"?"input":"change",()=>{
    renderAINodes();
    $("ai-rows").closest(".table-wrap").scrollTop=0;
  });
}

function openPicker(service) {
  const snapshot=state.aiData;
  const item=snapshot.services.find(s=>s.name===service);
  if(!snapshot.nodes.length || state.aiSaving || (!item && service!=="all")) return;
  state.choice={service,expected:item?item.pin:snapshot.master,target:null,nodes:snapshot.nodes};
  $("ai-picker-title").textContent=(item?service:"全部 AI 网站")+" · 手动选择";
  $("ai-picker-note").textContent=item?"仅影响该服务。探测失败时仍会保留你选的节点。":
    "统一选择优先。恢复分服务设置后，各服务会继续使用之前的选择。";
  $("ai-search").value="";
  $("ai-confirmation").textContent="仅影响新连接。订阅移除所选节点后将恢复自动。";
  $("ai-apply").disabled=true;
  $("ai-notice").hidden=true;
  renderPicker();
  $("ai-picker").showModal();
  $("ai-search").focus();
}
function renderPicker(){
  const choice=state.choice;
  const q=$("ai-search").value.trim().toLowerCase();
  const score=n=>n.services[choice.service]?.score;
  const rows=choice.nodes.filter(n=>n.name.toLowerCase().includes(q))
    .sort((a,b)=>(score(a)||Infinity)-(score(b)||Infinity)||(a.ms||Infinity)-(b.ms||Infinity));
  const content=rows.map(n=>{
    const row=aiElement("label");
    const option=aiElement("input");
    option.type="radio";
    option.name="aiNode";
    option.checked=n.name===choice.target;
    const label=aiElement("span",n.name+(n.name===choice.expected?" · 已固定":""));
    const test=score(n);
    const ok=!!test || (choice.service==="all" && n.ms);
    const detail=test?test+" ms · 服务通过":!n.ms?"基础探测未通过":choice.service==="all"?n.ms+" ms · 基础":
       n.services[choice.service]?sampleText(n.services[choice.service]):n.ms+" ms · 服务未测";
    row.append(option,label,aiElement("small",detail,ok?"ai-pass":"ai-fail"));
    option.addEventListener("change",()=>{
      choice.target=n.name;
      $("ai-apply").disabled=n.name===choice.expected;
      $("ai-confirmation").textContent="已选 "+n.name+(ok?"":"。该节点尚未通过检测，固定后可能暂时无法访问。");
    });
    return row;
  });
  $("ai-options").replaceChildren(...(content.length?content:[aiElement("p","没有匹配的节点","empty")]));
}
async function saveChoice(service,expected,target){
  if(state.aiSaving) return;
  state.aiSaving=true;
  state.controller?.abort();
  state.request++;
  state.busy=false;
  $("ai-picker").close();
  const note=$("ai-notice");
  note.hidden=false;
  note.textContent="正在应用选择…";
  try{
    const response=await fetch("/api/ai/selection",{method:"POST",
      headers:{"Content-Type":"application/json","X-Flow-Action":"select"},
      body:JSON.stringify({service,expected,target})});
    if(!response.ok) throw new Error(String(response.status));
    const data=await response.json();
    if(state.ai) renderAI(data);
    note.textContent=(service==="all"?"AI 网站":service)+(target?" 已固定到 "+target:service==="all"?" 已恢复分服务设置":" 已恢复自动选优")+"，新连接生效。";
  }catch(error){
    note.textContent=error.message==="409"?"节点或选择已变化，已重新读取，请再选一次。":"无法确认切换结果，请查看当前出口。";
    if(state.ai) refresh();
  }finally{state.aiSaving=false;}
}
$("ai-master-pick").addEventListener("click",()=>openPicker("all"));
$("ai-master-auto").addEventListener("click",()=>saveChoice("all",state.aiData.master,null));
$("ai-search").addEventListener("input",()=>{
  state.choice.target=null;
  $("ai-apply").disabled=true;
  $("ai-confirmation").textContent="从候选列表中选择一个节点。";
  renderPicker();
});
$("ai-cancel").addEventListener("click",()=>$("ai-picker").close());
$("ai-apply").addEventListener("click",()=>{
  const {service,expected,target}=state.choice;
  if(target) saveChoice(service,expected,target);
});

$("ai-toggle").addEventListener("click",async()=>{
  if(state.aiSaving || typeof state.aiData?.control!=="boolean") return;
  const enabled=!state.aiData.control && !state.aiData.error;
  const prompt=state.aiData.can_restore?(enabled?"启用 Flow 接管并加载分流策略？":"关闭 Flow 接管并重新加载 OpenClash 的原运行配置？已有的第三方覆写仍然生效。"):
    (enabled?"恢复自动探测和选优？":"暂停自动探测和选优？自动出口将交回路由器，保留手动固定和原有覆写。");
  if(!confirm(prompt+(state.aiData.can_restore?" 配置重载可能短暂影响连接。":""))) return;
  state.aiSaving=true;
  state.controller?.abort();
  state.request++;
  state.busy=false;
  $("ai-toggle").disabled=true;
  $("ai-integration").textContent="正在应用并检查配置…";
  try{
    const response=await fetch("/api/ai/control",{method:"POST",
      headers:{"Content-Type":"application/json","X-Flow-Action":"control"},
      body:JSON.stringify({enabled})});
    if(!response.ok) throw new Error();
    renderAI(await response.json());
  }catch{
    $("ai-integration").textContent="操作未确认，请核对 OpenClash 状态。";
  }finally{
    state.aiSaving=false;
    $("ai-toggle").disabled=false;
    refresh();
  }
});

$("anytls-toggle").addEventListener("change",async event=>{
  const current=state.aiData?.anytls, mode=event.target.value;
  if(!current || state.aiSaving || mode===current.mode) return;
  event.target.value=current.mode;
  const question=mode==="auto"?"确认开启自动修复？原配置和只改 SNI 都失败时，将尝试跳过代理服务器证书校验，无法确认服务器身份，可能泄露代理凭据。检测通过后也会对该节点的业务连接生效。":
    mode==="observe"?"切换到仅检测？恢复订阅原值，仅做保留证书校验的对照测试。":
    "关闭兼容检测并撤销修复？部分节点可能无法连接。";
  if(!confirm(question+" 配置重载可能短暂影响连接。")) return;
  state.aiSaving=true;
  state.controller?.abort();
  state.request++;
  state.busy=false;
  $("anytls-toggle").disabled=true;
  $("ai-toggle").disabled=true;
  const note=$("ai-notice");
  note.hidden=false;
  note.textContent="正在应用 AnyTLS 设置…";
  try{
    const response=await fetch("/api/ai/anytls",{method:"POST",
      headers:{"Content-Type":"application/json","X-Flow-Action":"anytls"},
      body:JSON.stringify({mode})});
    if(!response.ok) throw new Error();
    renderAI(await response.json());
    note.textContent="已更新兼容模式，正在核对配置。";
  }catch{
    note.textContent="未能确认应用结果，请核对当前状态。";
  }finally{
    state.aiSaving=false;
    refresh();
  }
});

async function refreshNasLink() {
  const panel = $("nas-link");
  if (!panel) return;
  const latency = ms => ms == null ? "未响应" : ms + " ms";
  const links = s => "主路由 " + latency(s.main) + " · 旁路由 " + latency(s.vm);
  const stats = ({delta:d}) => [
    ["收包",d.rx_packets],["发包",d.tx_packets],["网桥收包",d.bridge_rx],
    ["接收错误",d.rx_errors],["CRC",d.rx_crc_errors],["漏包",d.rx_missed_errors],
    ["丢包",d.rx_dropped],["帧错误",d.rx_frame_errors],["发送错误",d.tx_errors],["冲突",d.collisions]
  ].map(([k,v]) => k + " " + (v ?? "—")).join(" · ");
  try {
    const r = await fetch("/api/nas-link", {signal:AbortSignal.timeout(5000)});
    if (r.status === 204) return;
    if (!r.ok) throw Error();
    const {latest:s,events} = await r.json();
    const stale = Date.now()/1000 - s.ts > 45;
    panel.hidden = false;
    panel.classList.toggle("warning", stale || s.alerts.length > 0);
    $("link-state").textContent = [
      stale ? "采样已中断" : s.alerts.join("，") || "正常",
      s.nic, s.speed > 0 ? s.speed + " Mbps" : "速率未知", links(s),
      shortTime.format(s.ts*1000)
    ].join(" · ");
    $("link-stats").textContent = "上个采样间隔 · " + stats(s);
    $("link-events").replaceChildren(...events.map(e => {
      const li = document.createElement("li");
      li.textContent = [fullTime.format(e.ts*1000),e.event,...e.alerts,links(e),stats(e)].join(" · ");
      return li;
    }));
  } catch {
    panel.hidden = false;
    panel.classList.add("warning");
    $("link-state").textContent = "无法获取采样，以下为上次读取的记录";
  }
  setTimeout(refreshNasLink,15000);
}
refreshNasLink();

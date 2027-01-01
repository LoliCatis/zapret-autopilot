"use strict";
const $ = (id) => document.getElementById(id);
let S = null, apps = null, chosen = new Map(), sitesDirty = false, shown = {}, asking = "";

// Имена приходят из чужих подписок, поэтому только текстом, никакого HTML.
function el(tag, text, cls) { const e = document.createElement(tag); if (text) e.textContent = text; if (cls) e.className = cls; return e; }
function button(text, cls, f) { const b = el("button", text, cls); b.type = "button"; b.onclick = f; return b; }

async function api(path, body) {
  const r = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", body: JSON.stringify(body) });
  const v = await r.json();
  if (!r.ok) throw new Error(v.error || "не вышло");
  return v;
}
let noteT;
function note(text, good) {
  const n = $("note"); clearTimeout(noteT);
  n.hidden = !text; n.className = good ? "good" : ""; n.textContent = text ? text[0].toUpperCase() + text.slice(1) : "";
  if (good) noteT = setTimeout(() => note(""), 4000);
}
// act отправляет действие и сразу показывает, что вышло.
async function act(path, body, ok) {
  try { await api(path, body); note(ok || "", true); return true; }
  catch (e) { note(e.message); return false; }
  finally { shown = {}; await tick(); }
}

function plural(n, one, few, many) {
  const a = n % 10, b = n % 100;
  return n + " " + (a === 1 && b !== 11 ? one : a > 1 && a < 5 && (b < 12 || b > 14) ? few : many);
}

function head(s) {
  if (s.phase === "starting") return ["Включаю", s.error, !!s.error];
  if (s.phase === "stopping") return ["Выключаю", ""];
  if (s.phase === "off") return s.error ? ["Не включилось", s.error, true]
    : ["Выключено", s.profiles.length || s.mode === "none" ? "Нажми, чтобы включить" : "Добавь подключение или выбери «Ничего», тогда заработает один запрет"];
  if (s.error) return ["Пробую снова", s.error, true];
  const z = s.zapret.on, v = s.vpn;
  if (v.on && v.error) return [z ? "Работает только запрет" : "VPN не отвечает", v.error, true];
  if (s.mode === "all") return v.ok ? ["VPN работает", "Весь интернет идёт через VPN"] : ["Проверяю VPN", ""];
  if (s.mode === "none") return z ? ["Запрет работает", "Метод «" + s.zapret.method + "»"] : ["Включено", s.zapret.text];
  return [v.ok && z ? "VPN и запрет работают" : v.ok ? "VPN работает" : "Проверяю VPN", z ? "Запрет: «" + s.zapret.method + "»" : s.zapret.text];
}

function serverName(s) {
  const p = s.profiles.find((p) => p.id === s.profile);
  if (!p) return "Добавить подключение";
  if (p.nodes.length === 1) return p.name;
  return p.name + ": " + (s.node || (s.vpn.server ? "самый быстрый, сейчас " + s.vpn.server : "самый быстрый"));
}

// once перерисовывает кусок, только если его данные поменялись.
function once(key, data, f) { const j = JSON.stringify(data); if (shown[key] !== j) { shown[key] = j; f(); } }

function render(s) {
  const [h, sub, bad] = head(s), on = s.want;
  $("head").textContent = h; $("sub").textContent = sub || ""; $("sub").className = bad ? "bad" : "";
  const p = $("power"); p.className = (on ? "on" : "") + (s.phase === "starting" || s.phase === "stopping" ? " busy" : "");
  p.setAttribute("aria-pressed", on); p.setAttribute("aria-label", on ? "Выключить" : "Включить"); p.title = on ? "Выключить" : "Включить";
  for (const r of document.getElementsByName("mode")) r.checked = r.value === s.mode;
  $("srvname").textContent = serverName(s);
  once("roads", [s.roads, s.apps, s.sites, s.mode, s.phase, s.vpn.ms, s.vpn.ok, s.zapret], () => lanes(s));
  once("profiles", [s.profiles, s.profile, s.node, asking], () => profiles(s));
  once("best", [s.best, s.zapret, s.mode, s.want], () => best(s));
  once("logs", s.logs, () => { const sec = $("tab-log"), end = sec.scrollHeight - sec.scrollTop - sec.clientHeight < 40; $("logs").textContent = s.logs.join("\n"); if (end) sec.scrollTop = sec.scrollHeight; });
  once("apps", s.apps, () => { chosen = new Map(s.apps.map((a) => [a.id, a])); appList(); });
  if (!sitesDirty) once("sites", s.sites, () => { $("sites").value = s.sites.join("\n"); });
  if (s.zapret.of) { $("zbar").max = s.zapret.of; $("zbar").value = s.zapret.n; }
  $("zbar").hidden = !s.zapret.of;
}

function lanes(s) {
  const nice = new Map(s.apps.map((a) => [a.id.toLowerCase(), a.name]));
  const show = (n) => nice.get(n.toLowerCase()) || n.replace(/\.exe$/i, "");
  const fill = (id, road, idle, empty) => {
    const box = $(id), busy = s.roads.filter((r) => r[road]).map((r) => ({ ...r, name: show(r.name) }));
    box.replaceChildren(...busy.map((r) => { const c = el("span", r.name); c.title = plural(r[road], "соединение", "соединения", "соединений"); c.append(el("em", " " + r[road])); return c; }),
      ...idle.filter((n) => !busy.some((r) => r.name.toLowerCase() === n.toLowerCase())).map((n) => { const c = el("span", n, "idle"); c.title = "сейчас молчит"; return c; }));
    if (!box.childNodes.length) box.append(el("p", empty, "hint"));
  };
  const live = s.phase === "on";
  $("lane-vpn-s").textContent = s.mode === "none" ? "выключен в этом режиме" : !live ? "" : s.vpn.ok ? "отвечает за " + s.vpn.ms + " мс" : s.vpn.error ? "сервер не отвечает, мимо ничего не уходит" : "проверяю";
  const names = s.apps.map((a) => a.name);
  fill("lane-vpn", "vpn", s.mode === "apps" ? names.concat(s.sites) : [], s.mode === "all" ? "все приложения" : s.mode === "apps" ? "выбери приложения на соседней вкладке" : "никого");
  $("lane-zap-s").textContent = s.mode === "all" ? "не нужен в этом режиме" : s.zapret.on ? "метод «" + s.zapret.method + "»" : live ? s.zapret.text : "";
  fill("lane-zap", "zapret", s.mode === "all" ? [] : ["YouTube", "Discord"], "никого");
  // На Windows запрет работает ниже движка, и соединений по одному он не показывает.
  if (s.os === "windows" && s.zapret.on) for (const c of $("lane-zap").children) { c.className = ""; c.title = ""; }
  fill("lane-dir", "direct", [], !live ? "весь интернет" : s.os === "windows" && s.mode === "none" ? "все приложения" : "никого");
}

function best(s) {
  const z = s.zapret;
  $("zname").textContent = z.on ? "Включён метод «" + z.method + "»" : "Запрет сейчас выключен";
  $("ztext").textContent = z.text || (s.mode === "all" ? "Всё идёт через VPN" : "Включи программу, и он сам подберёт метод");
  $("rerank").disabled = !s.want || s.mode === "all";
  $("best").replaceChildren(...s.best.map((b) => {
    const li = el("li", "", b.name === z.method ? "cur" : "");
    li.append(el("b", b.name), el("span", b.failed && b.failed.length ? "не открыл: " + b.failed.join("; ") : "открыл всё"));
    return li;
  }));
}

function profiles(s) {
  if (!s.profiles.length) return $("profiles").replaceChildren(el("li", "Подключений пока нет. Добавь первое ниже.", "empty"));
  $("profiles").replaceChildren(...s.profiles.map((p) => {
    const cur = p.id === s.profile, li = el("li", "", cur ? "cur" : ""), d = el("div", "", "grow");
    d.append(el("b", p.name), el("small", (p.sub ? "подписка, " : "") + p.kind + (p.nodes.length > 1 ? ", " + plural(p.nodes.length, "сервер", "сервера", "серверов") : "")));
    li.append(d);
    if (asking === p.id) {
      li.append(el("span", "Удалить вместе с ключами?"), button("Удалить", "warn", () => { asking = ""; act("delete", { ID: p.id }, "Удалено"); }), button("Оставить", "plain", () => { asking = ""; render(S); }));
      return li;
    }
    if (p.nodes.length > 1) {
      const sel = el("select"); sel.setAttribute("aria-label", "Сервер");
      sel.append(new Option("Самый быстрый", ""), ...p.nodes.map((n) => new Option(n, n)));
      sel.value = cur ? s.node : ""; sel.onchange = () => act("choose", { ID: p.id, Node: sel.value });
      li.append(sel);
    }
    if (p.sub) li.append(button("Обновить", "plain", () => act("refresh", { ID: p.id }, "Список серверов обновлён")));
    if (!cur) li.append(button("Выбрать", "", () => act("choose", { ID: p.id, Node: "" })));
    li.append(button("Удалить", "plain", () => { asking = p.id; render(S); }));
    return li;
  }));
}

async function loadApps() {
  $("again").disabled = true;
  try { apps = await api("apps") || []; } catch (e) { note(e.message); apps = []; }
  $("again").disabled = false; appList();
}
function appList() {
  const q = $("find").value.trim().toLowerCase();
  const all = new Map([...chosen.values()].map((a) => [a.id, a]));
  for (const a of apps || []) all.set(a.id, a);
  const rows = [...all.values()].filter((a) => (a.name + " " + a.id).toLowerCase().includes(q))
    .sort((a, b) => chosen.has(b.id) - chosen.has(a.id) || a.name.localeCompare(b.name, "ru"));
  const list = $("applist"), top = list.scrollTop;
  list.replaceChildren(...rows.map((a) => {
    const li = el("li"), l = el("label"), c = el("input"); c.type = "checkbox"; c.checked = chosen.has(a.id);
    c.onchange = () => { c.checked ? chosen.set(a.id, { id: a.id, name: a.name }) : chosen.delete(a.id); act("apps", { Apps: [...chosen.values()] }); };
    l.append(c, el("span", a.name)); if (a.id.toLowerCase().endsWith(".exe")) l.append(el("small", a.id));
    li.append(l); return li;
  }));
  if (!rows.length) list.append(el("li", apps ? "Ничего не нашлось" : "Ищу приложения", "empty"));
  list.scrollTop = top;
}

function tab(name) {
  for (const b of document.querySelectorAll("nav button")) b.setAttribute("aria-selected", b.dataset.tab === name);
  for (const x of document.querySelectorAll("main > section")) x.hidden = x.id !== "tab-" + name;
  if (name === "apps" && !apps) loadApps();
  if (name === "log") $("tab-log").scrollTop = 1e9;
}

$("power").onclick = () => act("power", { On: !S.want });
for (const r of document.getElementsByName("mode")) r.onchange = () => act("mode", { Mode: r.value });
for (const b of document.querySelectorAll("nav button")) b.onclick = () => tab(b.dataset.tab);
$("server").onclick = () => tab("conns");
$("find").oninput = appList; $("again").onclick = loadApps;
$("rerank").onclick = () => act("rerank", {}, "Подбираю метод заново");
$("sites").oninput = () => { sitesDirty = true; };
$("savesites").onclick = async () => { if (await act("sites", { Sites: $("sites").value.split("\n") }, "Сайты сохранены")) { sitesDirty = false; shown = {}; render(S); } };
$("file").onchange = async (e) => {
  const f = e.target.files[0]; e.target.value = "";
  if (!f) return;
  if (f.size > 4 << 20) return note("Файл слишком большой, это не настройки подключения");
  add(await f.text(), $("name").value || f.name.replace(/\.[^.]+$/, ""));
};
$("add").onsubmit = (e) => { e.preventDefault(); add($("text").value, $("name").value); };
async function add(text, name) {
  const b = $("add").querySelector("button"); b.disabled = true;
  if (await act("add", { Text: text, Name: name }, "Подключение добавлено")) $("text").value = $("name").value = "";
  b.disabled = false;
}

async function tick() { try { S = await api("state"); render(S); } catch { $("sub").textContent = "Программа не отвечает"; } }
(async function loop() { await tick(); setTimeout(loop, 1000); })();

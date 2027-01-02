// kiz dashboard: pure logic (no DOM) — search terms, version comparison, the shared URL, ports.
// Loaded by index.html as a classic script (functions become globals) and by Node for the unit tests
// (kiz-core/tests/js/search.test.cjs, `node --test`).
"use strict";

// ---- software names and versions (node>=22, ruby~>3.2, ubuntu<24) ----
const SW_ALIASES = {nodejs: "node", "node.js": "node", postgresql: "postgres", "amazon-linux": "amazonlinux"};
const swName = n => { n = String(n).trim().toLowerCase(); return SW_ALIASES[n] || n; };
// a leading "1:" is a Debian/RPM epoch (Trivy's InstalledVersion of openssh-server: 1:9.6p1-3ubuntu13), which the
// package list (9.6p1) and the user's terms leave out
const verNums = v => (String(v).replace(/^\d+:/, "").match(/\d+/g) || []).map(Number);
function cmpVer(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) { const d = (a[i] || 0) - (b[i] || 0); if (d) return d; }
  return 0;
}
function verOk(have, op, want) {
  const h = verNums(have), w = verNums(want);
  if (!h.length) return false;
  const c = cmpVer(h, w), same = w.every((x, i) => h[i] === x);
  switch (op) {
    case ">=": return c >= 0;
    case ">": return c > 0 && !same;          // node>22: 23 and up (22.11 is still "22")
    case "<=": return c <= 0 || same;
    case "<": return c < 0;
    case "=": case "@": return same;          // node@22: any 22.x
    case "^": return h[0] === w[0] && c >= 0;   // npm caret: same major, this or newer
    case "~>": {                                // Gemfile: ~>3.2 = >=3.2, <4 ; ~>3.2.1 = >=3.2.1, <3.3
      const up = w.length > 1 ? w.slice(0, -1) : w;
      return c >= 0 && up.every((x, i) => h[i] === x);
    }
  }
  return false;
}
// CVSS base scores (cvss>=9): plain numbers, so cvss>9 includes 9.8 (unlike node>22)
function scoreOk(have, op, want) {
  if (typeof have !== "number") return false;
  const w = Number(want);
  switch (op) {
    case ">=": return have >= w;
    case ">": return have > w;
    case "<=": return have <= w;
    case "<": return have < w;
    case "=": case "@": return have === w;
  }
  return false;
}
// "AWS prod node >= 22" -> [{text:"aws"}, {text:"prod"}, {name:"node", op:">=", ver:"22"}]
function parseQuery(q) {
  const norm = String(q).replace(/\s*(>=|<=|~>|\^|>|<|=|@)\s*(?=\d)/g, "$1");
  return norm.split(/\s+/).filter(Boolean).map(t => {
    const m = t.match(/^(.+?)(>=|<=|~>|\^|>|<|=|@)(\d[\w.]*)$/);
    return m ? {name: swName(m[1]), op: m[2], ver: m[3]} : {text: t.toLowerCase()};
  });
}

// package type (Trivy) -> the runtime or OS it runs on: node<=22 also shows npm vulnerabilities
// in apps on Node 22 or older, but not their Ruby or Rails problems
const ECO = {npm: "node", yarn: "node", pnpm: "node", bun: "node", "node-pkg": "node",
  bundler: "ruby", gemspec: "ruby", pip: "python", pipenv: "python", poetry: "python", uv: "python", "python-pkg": "python",
  gomod: "go", gobinary: "go", jar: "java", pom: "java", gradle: "java", sbt: "java", composer: "php",
  cargo: "rust", nuget: "dotnet", "dotnet-core": "dotnet"};
const ecoOf = g => { const k = String((g && g.key) || "").split("|"); return k[1] === "vuln" ? (ECO[k[2]] || swName(k[2] || "")) : ""; };

// ---- the shared URL: #tab=inv&q=node>=22&g=<group>&a=<asset>&p=<app folder> ----
const TABS = ["act", "trend", "eol", "inv"];
const BY = ["wazuh", "zabbix", "scan"];   // which tool found a 対応 card (collect.py "by")
function parseHash(hash) {
  const p = new URLSearchParams(String(hash || "").replace(/^#/, ""));
  return {q: (p.get("q") || "").trim(), tab: TABS.includes(p.get("tab")) ? p.get("tab") : "act",
    invGroups: new Set(p.getAll("g")), invOpen: p.get("a") || null, app: p.get("app") || null,
    by: BY.includes(p.get("by")) ? p.get("by") : null, card: p.get("c") || null};
}
function buildHash(st) {
  const p = new URLSearchParams();
  if (st.q) p.set("q", st.q);
  if (st.tab && st.tab !== "act") p.set("tab", st.tab);
  if (!st.tab || st.tab === "act") {
    if (st.by) p.set("by", st.by);                              // 対応 of one tool (the ledger's links)
    if (st.card) p.set("c", st.card);                           // the card opened (its key: ids change every load)
  }
  if (st.tab === "inv") {
    for (const g of st.invGroups || []) p.append("g", g);
    if (st.invOpen) p.set("a", st.invOpen);
    if (st.app) p.set("app", st.app);                          // an app's own page (its folder)
  }
  return p.toString().replace(/\+/g, "%20");
}

// objects in info lists (apps): their text for search; an app folder also as "<dir>/" (the filter its name sets)
// Docker files and FROM images count too ("docker", "Dockerfile", "node:18")
const itemText = x => x && typeof x === "object"
  ? [x.name, x.dir, x.dir ? x.dir + "/" : "", x.url, ...((x.docker || {}).files || []), ...((x.docker || {}).images || [])]
      .filter(Boolean).join(" ") : String(x ?? "");

// The apps a 対応 card is about: each place's folder -> the app folder that contains it (longest match).
// appDirs(asset) lists the asset's app folders. Places without a folder (Lambda, OS packages) are skipped.
// A long app name ("sample/internal-backend-api/apollo-server") may wrap, but only after a /
const pathParts = name => String(name).match(/[^/]*\/|[^/]+$/g) || [""];

// nameOf(asset, dir): the name the 台帳 shows for that app ("mono/front"); empty: the folder's name
function appsOf(g, appDirs, nameOf = () => "") {
  const out = new Map();
  for (const p of (g && g.places) || []) {
    if (!p.scope) continue;
    const dir = appDirs(p.asset).filter(d => p.scope === d || p.scope.startsWith(d + "/")).sort((a, b) => b.length - a.length)[0];
    if (dir && !out.has(p.asset + "\n" + dir)) out.set(p.asset + "\n" + dir, {asset: p.asset, dir, name: nameOf(p.asset, dir) || dir.split("/").pop()});
  }
  return [...out.values()];
}

// 問題の多い場所 (the 対応 tab, in place of the old map of cells): one row per server and per app, with
// the number of places per level and kind, most serious first. A place inside an app's folder counts for
// the app ("repo/front"); any other place, and every Zabbix problem, counts for the server.
//   appDirs(asset): the app folders of a server; nameOf(asset, dir): the app's name (empty: the folder's)
const HOT_LEVELS = ["critical", "high", "warning"];
const HOT_WEIGHT = {critical: 10, high: 3, warning: 1};
function hotspots(groups, appDirs, nameOf = () => "") {
  const rows = new Map();
  const row = (type, asset, dir) => {
    const key = type + "\n" + asset + "\n" + (dir || "");
    if (!rows.has(key)) rows.set(key, {type, asset, dir: dir || "", name: type === "app" ? (nameOf(asset, dir) || dir.split("/").pop()) : asset,
                                       n: {critical: new Map(), high: new Map(), warning: new Map()}});
    return rows.get(key);
  };
  // a place counts at its own level (one key can be Critical in one app and High in another)
  const add = (r, g, level) => { const m = r.n[level || g.level]; if (m) m.set(g.kind, (m.get(g.kind) || 0) + 1); };
  for (const g of groups || []) {
    const places = (g.places || []).filter(p => p && p.asset);
    if (!places.length) { for (const h of g.hosts || []) add(row("server", h.name), g); continue; }
    for (const p of places) {
      const dir = p.scope ? appDirs(p.asset).filter(d => p.scope === d || p.scope.startsWith(d + "/")).sort((a, b) => b.length - a.length)[0] : "";
      add(dir ? row("app", p.asset, dir) : row("server", p.asset), g, p.level);
    }
  }
  const total = r => HOT_LEVELS.map(l => [...r.n[l].values()].reduce((a, b) => a + b, 0));
  // one danger score per place, so 1 Critical and 10 High can be compared: Critical 10, High 3, 注意 1 each
  const score = sum => sum.reduce((a, n, i) => a + n * HOT_WEIGHT[HOT_LEVELS[i]], 0);
  return [...rows.values()]
    .map(r => { const sum = total(r);
      return {type: r.type, asset: r.asset, dir: r.dir, name: r.name, sum, score: score(sum),
              worst: HOT_LEVELS.find((l, i) => sum[i]) || null,
              counts: Object.fromEntries(HOT_LEVELS.map(l => [l, [...r.n[l].entries()].sort((a, b) => b[1] - a[1])]))}; })
    .filter(r => r.score)
    .sort((a, b) => b.score - a.score || b.sum[0] - a.sum[0] || b.sum[1] - a.sum[1] || a.name.localeCompare(b.name))
    .map(({sum, ...r}) => r);
}

// Map rows after a search: an asset stays when it matches by itself, or when one of its 対応 matched
// (e.g. "docker" matches a Dockerfile finding), so the 台帳 list and its badge always agree.
const keepAssets = (map, hit, withProblems) => map
  .map(r => ({...r, hosts: r.hosts.filter(h => hit(h.name) || withProblems.has(h.name))}))
  .filter(r => r.hosts.length);

// ---- listening ports ----
// Well-known ports (what usually listens there), for the 待ち受けポート list.
const PORT_NAME = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
  111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios", 138: "netbios", 139: "netbios (smb)", 143: "imap", 161: "snmp",
  389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "smtp (submission)", 631: "ipp", 636: "ldaps",
  873: "rsync", 993: "imaps", 995: "pop3s", 1433: "sql server", 1521: "oracle", 2049: "nfs", 2375: "docker (平文)",
  2376: "docker", 3000: "開発用 web", 3306: "mysql", 3389: "rdp", 5000: "開発用 web", 5432: "postgresql", 5672: "amqp",
  5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt", 9000: "php-fpm など",
  9090: "prometheus など", 9200: "elasticsearch", 10050: "zabbix agent", 10051: "zabbix server", 11211: "memcached",
  27017: "mongodb"};
// "0.0.0.0:22 sshd", "[::]:22" ... -> [{port, name: "ssh / sshd", scope: 全体 | 特定の IP | この中だけ, addrs}]
function groupPorts(list) {
  const by = new Map();
  for (const x of list || []) {
    const m = String(x).match(/^(.*):(\d+|\*)(?:\s+(.*))?$/);
    if (!m) continue;
    const port = m[2], addr = m[1].replace(/%\S+$/, ""), proc = (m[3] || "").trim();
    const r = by.get(port) || {port, addrs: [], procs: []};
    r.addrs.push(addr);
    if (proc && !r.procs.includes(proc)) r.procs.push(proc);
    by.set(port, r);
  }
  const open = a => ["0.0.0.0", "[::]", "*", ""].includes(a);
  const local = a => /^(127\.|\[::1\]|localhost)/.test(a);
  return [...by.values()].sort((a, b) => Number(a.port) - Number(b.port)).map(r => ({
    port: r.port,
    name: [PORT_NAME[r.port] || "", ...r.procs].filter((x, i, a) => x && a.indexOf(x) === i).join(" / "),
    scope: r.addrs.some(open) ? "全体" : r.addrs.every(local) ? "この中だけ" : "特定の IP",
    addrs: r.addrs,
  }));
}

// What a tab's number counts, shown on hover: 対応 and 期限 count kinds of problems (the same problem on
// several places is one row), 台帳 counts places (a server, a Lambda function, an RDS ... each one).
const BADGE_TITLE = {act: ["問題の種類 ", "（同じ問題は場所をまたいで 1 行）"], eol: ["期限が過ぎたものの種類 ", "（半年以内・1 年以内はページにだけ出す）"],
  inv: ["問題のある場所 ", "（サーバ・関数など 1 つずつ）"], trend: ["増え続けているグラフ ", ""]};
function badgeTitle(tab, n) {
  const t = BADGE_TITLE[tab];
  return t && n !== null && n !== undefined ? `${t[0]}${n}${t[1]}` : "";
}

const BADGE_UNIT = {act: "種類", trend: "件", eol: "種類", inv: "か所"};
const badgeUnit = tab => BADGE_UNIT[tab] || "";
// a vulnerability card's highest CVSS, over the places it shows (after a search, only those)
function cvssOf(g) {
  if (!g || g.kind !== "vuln") return null;
  const s = (g.places || []).map(p => p.cvss).filter(x => typeof x === "number");
  return s.length ? Math.max(...s) : null;
}
// a search with a version or score condition (node>=22, cvss>=9): it is about problems, not only places
const hasCondition = terms => terms.some(t => t.name);

// the running containers a card is about ("コンテナ <name>（<image>）"): they are in no app folder, so
// the card names them next to its apps. "app01: コンテナ …": the same name on two servers (collect.py)
function containersOf(g) {
  const names = ((g && g.wheres) || []).map(w => (String(w).match(/(?:^|: )コンテナ (\S+?)（/) || [])[1]).filter(Boolean);
  return [...new Set(names)];
}

// the 期限 tab's number: only what is past its end (Critical). Half a year or a year ahead is on the page,
// but is not counted: it is planned, not done now
const eolBadge = groups => (groups || []).filter(g => g.kind === "eol" && g.level === "critical").length;

// the command that looks for secrets in one app of kiz server (an app page whose secrets were never looked at):
// the app's folder too, as ./kiz scan reads only the folders it is given. Copied into a shell: quoted when needed.
// None for another server: ./kiz scan <server> --secrets sends no app files any more (the kiz agent will look there).
// the name a server's commands to copy use (./kiz scan, its app folders): the scan's name for its map cell (the
// ssh name; kiz server's own), not the display name, which may be another; the name as given when no cell
function scanNameOf(cell, name) {
  return cell && typeof cell.scan === "string" && cell.scan ? cell.scan : name;
}
function shellWord(s) {
  return /^[A-Za-z0-9._@\/-]+$/.test(s) ? s : `'${String(s).replace(/'/g, "'\\''")}'`;
}
function secretScanCmd(asset, dir) {
  if (/\p{C}/u.test(dir)) return "";   // pasted, a control character would act on the terminal (sources.printable)
  return asset === "kiz server" ? `./kiz scan kiz-server ${shellWord(dir)}` : "";
}
// an app's secrets on the page: tone (muted, ok, high), the words, and the command that looks (or "").
// Another server's count is kept from its last --secrets scan, which nothing reads again: never green or
// orange as if read today
function leakOf(secrets, scanName, dir) {
  const here = scanName === "kiz server", cmd = secretScanCmd(scanName, dir);
  if (secrets === null || secrets === undefined) {
    return here ? {tone: "muted", t: `秘密の値：未検査。検査するコマンド：${cmd}`, cmd}
      : {tone: "muted", t: "秘密の値：未検査（対象サーバの上で調べる kiz agent を準備中）", cmd: ""};
  }
  const said = secrets === 0 ? "見つかりませんでした" : `${secrets} か所`;
  if (!here) return {tone: "muted", t: `秘密の値：${said}（前の検査の結果。kiz は今は確かめ直せない）`, cmd: ""};
  return {tone: secrets === 0 ? "ok" : "high", t: `秘密の値：${said}`, cmd: ""};
}


// What kiz server receives from a server (info["監視"], from ./kiz scan; Zabbix's state is Zabbix's own, now),
// and the command that adds what is missing: ./kiz scan <server> prints the steps (./kiz install on kiz server).
const MONITOR_TEXT = {
  wazuh: {active: "届いている", stopped: "登録はあるが止まっている", none: "エージェントなし", pending: "登録待ち",
          unknown: "確かめられなかった"},
  zabbix: {available: "届いている", stopped: "登録はあるが届いていない", none: "エージェントなし",
           pending: "登録したばかり（データ待ち）", unknown: "確かめられなかった"}};
// "YYYY-MM-DD HH:MM" in the viewer's time zone; "" for a time that is not one
function shownTime(d) {
  if (Number.isNaN(d.getTime())) return "";
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function monitorRows(mon, asset, checked) {
  if (!mon || typeof mon !== "object") return null;
  // ✓ arrives, ✕ missing; "…" for a state that is not a missing agent (registered just now, or not checked)
  const ok = (k, v) => v === (k === "wazuh" ? "active" : "available") ? true : v === "pending" || v === "unknown" ? null : false;
  // Each row: what is wrong (text; empty when the ✓ already says it arrives) and its 最終更新日 (at), apart, so
  // the times line up. Wazuh's word and the apps are the scan's, so is their time: kiz does not collect when a
  // Wazuh agent last reported, and the scan's time is named as such. Zabbix's: its agent's newest value.
  // a day alone (older scans) stays a day: new Date() would read it as midnight UTC and show a made-up time
  const scanned = !checked ? "" : /^\d{4}-\d{2}-\d{2}$/.test(String(checked)) ? String(checked)
    : shownTime(new Date(String(checked)));
  const heard = Number.isFinite(mon.zabbixAt) && mon.zabbixAt > 0 ? shownTime(new Date(mon.zabbixAt * 1000)) : "";
  const byScan = scanned ? `最終更新日：${scanned}（検査のとき）` : "";
  const wazuhText = mon.wazuh === "active" && byScan ? "" : MONITOR_TEXT.wazuh[mon.wazuh] || "確かめられなかった";
  const zabbixText = mon.zabbix === "available" && heard ? "" : MONITOR_TEXT.zabbix[mon.zabbix] || "確かめられなかった";
  // said: the word a screen reader gets for a row whose ✓ stands alone (the mark is aria-hidden)
  const rows = [
    {label: "Wazuh エージェント（侵入検知・OS の設定の検査）", ok: ok("wazuh", mon.wazuh), text: wazuhText, at: byScan,
     said: wazuhText ? "" : MONITOR_TEXT.wazuh.active},
    {label: "Zabbix エージェント（死活・負荷）", ok: ok("zabbix", mon.zabbix), text: zabbixText,
     at: heard ? `最終更新日：${heard}` : "", said: zabbixText ? "" : MONITOR_TEXT.zabbix.available},
    {label: "kiz agent（アプリの検査）", ok: null, text: "まだ無い（今は ./kiz scan が SSH で読む）", at: byScan, said: ""}];
  const missing = rows.slice(0, 2).some(r => r.ok === false);
  const q = /^[A-Za-z0-9._@-]+$/.test(asset) ? asset : `'${String(asset).replace(/'/g, "'\\''")}'`;
  return {rows, cmd: !missing ? "" : asset === "kiz server" ? "./kiz install" : `./kiz scan ${q}`};
}

// A card's places under their 台帳 group ("AWS stg: Lambda", "サーバ"), so the card says which AWS
// account (or which kind of target) each place is in. Groups by name; places without a group last.
function hostsByGroup(hosts, rowOf) {
  const by = new Map();
  for (const h of hosts || []) {
    // own names only: a server named "constructor" must not read Object.prototype's
    const g = Object.hasOwn(rowOf, h.name) && typeof rowOf[h.name] === "string" ? rowOf[h.name] : "";
    if (!by.has(g)) by.set(g, []);
    by.get(g).push(h.name);
  }
  return [...by.entries()].map(([g, names]) => [g, names.sort()])
    .sort((a, b) => (a[0] === "") - (b[0] === "") || a[0].localeCompare(b[0]));
}

// 対応's overall bar: problems by level, one per card and place (a card's "N か所" adds up), not the servers
// they are on: cvss>=9 found 31 kinds of problems on 2 servers and said "Critical 2 か所" (2026-11-14)
function levelCounts(groups) {
  const n = {critical: 0, high: 0, warning: 0};
  for (const g of groups || []) if (g.level in n) n[g.level] += g.count || 0;
  return n;
}

// Wazuh's and Zabbix's own page of one server. Only on this machine (the SSH tunnel): shared through Cloudflare,
// those screens are not there. Their ports: the same distance from the dashboard's as in .env (links: the
// server's /api/state), since a tunnel may move all three (the dev EC2's 15490-15492).
const LOCAL_HOSTS = ["localhost", "127.0.0.1", "::1", "[::1]"];
function toolLinks(loc, links, zabbixId, wazuhId) {
  const host = String((loc && loc.hostname) || "");
  if (!LOCAL_HOSTS.includes(host)) return {zabbix: null, wazuh: null};
  const portOf = u => { const m = String(u || "").match(/:(\d+)(?:\/|$)/); return m ? Number(m[1]) : NaN; };
  const here = Number(loc.port) || 80, base = portOf(links && links.dashboard);
  const at = name => { const p = here + portOf(links && links[name]) - base; return p > 0 && p < 65536 ? p : 0; };
  const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const id = x => /^[0-9]{1,20}$/.test(String(x || ""));
  return {
    zabbix: id(zabbixId) && at("zabbix") ? `http://${h}:${at("zabbix")}/zabbix.php?action=problem.view&filter_set=1&hostids%5B%5D=${zabbixId}` : null,
    wazuh: id(wazuhId) && at("wazuh") ? `http://${h}:${at("wazuh")}/app/endpoints-summary#/agents?tab=welcome&agent=${wazuhId}` : null};
}

// One server's 対応 cards, most serious first (then by title), and how many cards per level: the ledger shows the
// top few and "N 件をすべて見る". Counted per card on this server, not every server's places (levelCounts).
// By the card's servers (display names, as the ledger's): its places hold scan names, and one server's scan name
// can be another's display name. Places only for a card with no servers.
const LEVEL_RANK = {critical: 3, high: 2, warning: 1};
function assetGroups(groups, asset) {
  const mine = g => (g.hosts || []).length ? g.hosts.some(h => h.name === asset) : (g.places || []).some(p => p.asset === asset);
  const list = (groups || []).filter(mine)
    .sort((a, b) => (LEVEL_RANK[b.level] || 0) - (LEVEL_RANK[a.level] || 0) || String(a.title).localeCompare(String(b.title)));
  const levels = {critical: 0, high: 0, warning: 0};
  for (const g of list) if (g.level in levels) levels[g.level]++;
  return {list, levels};
}

// 問題の多い場所's header: the top 10, or, opened in full, how many places it shows then
const HOT_CAP = 10;
function hotHeader(total, expanded) {
  return expanded && total > HOT_CAP ? `問題の多い場所（全 ${total} か所）` : `問題の多い場所トップ${HOT_CAP}`;
}

// ---- the OS packages of each server (/api/packages): nginx, nginx>=1.24, with or without a vulnerability ----
// One term: a whole package name (libc6 is not "libc"), and with a version, that version too.
function pkgHit(pkgs, t) {
  if (!Array.isArray(pkgs) || !t || t.name === "cvss") return false;
  // /api/packages names them as the search does (nodejs -> node); a version term is named so already
  if (t.text) { const n = swName(t.text); return pkgs.some(p => p[0] === n); }
  return pkgs.some(p => p[0] === t.name && verOk(p[1], t.op, t.ver));
}
// A map cell's packages: by the name it was scanned by (state() gives every cell one), own properties only
// (a server may be named "constructor"). null: none known. Never by the cell's display name, which may be
// the name another server was scanned by.
function pkgsOf(all, c) {
  if (!all || !c || typeof c.scan !== "string" || !Object.prototype.hasOwnProperty.call(all, c.scan)) return null;
  return Array.isArray(all[c.scan]) ? all[c.scan] : null;
}
// Load them when a search starts, and again when the copy is 10 minutes old (a scan may have come in since);
// after a failure, in a minute.
const PKGS_TTL = 600000, PKGS_RETRY = 60000;
const pkgsStale = (terms, loadedAt, now, failed = false) =>
  terms.length > 0 && (!loadedAt || now - loadedAt >= (failed ? PKGS_RETRY : PKGS_TTL));
// The servers whose packages were not looked at (scanned before kiz kept them, only on Zabbix, an EC2 from
// the AWS list): a search by a package name cannot find them, so say which, not an empty result.
const isServer = c => /^サーバ/.test(String((c && c.info && c.info["種類"]) || "")) || (c && c.info && c.info["種類"]) === "EC2";
function pkgNote({terms, map, pkgs, loading, failed, okAt}) {
  if (!terms || !terms.some(t => t.name !== "cvss")) return "";
  if (!pkgs) return failed ? "パッケージの一覧を読めませんでした。パッケージの名前では探せていません。1 分後にもう一度読みます。"
    : loading ? "パッケージの一覧を読み込んでいます。" : "";
  if (failed) {
    const at = okAt ? new Date(okAt).toLocaleTimeString("ja-JP", {hour: "numeric", minute: "2-digit"}) : "前";
    return `パッケージの一覧を読み直せませんでした。${at} に読んだ一覧で探しています。1 分後にもう一度読みます。`;
  }
  const names = [...new Set((map || []).flatMap(r => r.hosts || []).filter(c => isServer(c) && !pkgsOf(pkgs, c)).map(c => c.name))].sort();
  if (!names.length) return "";
  const shown = names.slice(0, 5).join("、") + (names.length > 5 ? ` ほか ${names.length - 5} 台` : "");
  return `パッケージを確かめていない台が ${names.length} 台あります（${shown}）。この台は、パッケージの名前では探せません。` +
    "kiz server で ./kiz scan <台の名前> を実行すると、確かめ方が出ます。";
}

// The dashboard's language: the viewer's own choice (kept in the browser), else "" (kiz server's, kiz.toml)
const LANGS = ["ja", "en"];
const chooseLang = stored => LANGS.includes(stored) ? stored : "";
const stateUrl = lang => lang ? `/api/state?lang=${encodeURIComponent(lang)}` : "/api/state";
// latestLoader(fetchFor)(langNow): the state in the language asked last. An answer for an earlier ask (the viewer
// switched while it came) is not given back: the caller waits for the latest one instead.
function latestLoader(fetchFor) {
  let latest = null;
  return async langNow => {
    let p = latest = fetchFor(langNow()), st;
    for (;;) {
      try { st = await p; } catch (e) { if (p === latest) throw e; }   // an older ask's failure is not this one's
      if (p === latest) return st;
      p = latest;
    }
  };
}

// hostFlags(info): settings worth a second look, shown as tags next to a server's name: open to the world, not
// encrypted, waiting for a restart (a scan's kernel row, or the kiz agent's restart row: one tag either way)
function hostFlags(i) {
  const out = [];
  if (String(i["外部公開"] || "").startsWith("はい")) out.push("外部公開");
  if (String(i["暗号化"] || "").startsWith("いいえ")) out.push("暗号化なし");
  if (String(i["カーネル"] || "").includes("再起動待ち") || String(i["再起動待ち"] || "").startsWith("あり")) out.push("再起動待ち");
  return out;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {HOT_CAP, hotHeader, SW_ALIASES, swName, verNums, cmpVer, verOk, scoreOk, parseQuery, ECO, ecoOf, TABS, parseHash, buildHash,
    itemText, keepAssets, appsOf, pathParts, hotspots, PORT_NAME, groupPorts, badgeTitle, badgeUnit, cvssOf, hasCondition, containersOf, eolBadge,
    hostsByGroup, levelCounts, secretScanCmd, leakOf, scanNameOf, monitorRows, toolLinks, assetGroups, pkgHit, pkgsOf, pkgsStale, pkgNote,
    LANGS, chooseLang, stateUrl, latestLoader, hostFlags};
}

// Unit tests for the dashboard's search / URL / port logic (static/search.js).
// Run: node --test kiz-core/tests/js/   (no npm packages needed)
const test = require("node:test");
const assert = require("node:assert/strict");
const S = require("../../kiz_core/dashboard/static/search.js");

test("swName: aliases and case", () => {
  assert.equal(S.swName(" NodeJS "), "node");
  assert.equal(S.swName("node.js"), "node");
  assert.equal(S.swName("PostgreSQL"), "postgres");
  assert.equal(S.swName("rails"), "rails");
});

test("verOk: comparison operators", () => {
  const cases = [
    ["22.11", ">=", "22", true], ["21.9", ">=", "22", false],
    ["22.11", ">", "22", false], ["23", ">", "22", true],          // node>22 means 23 and up
    ["22.11", "<", "22", false], ["20", "<", "22", true],
    ["22.11", "<=", "22", true], ["23.0", "<=", "22", false],
    ["22.11", "@", "22", true], ["8.1.3.1", "=", "8.1", true], ["8.0", "=", "8.1", false],
  ];
  for (const [have, op, want, ok] of cases) assert.equal(S.verOk(have, op, want), ok, `${have} ${op} ${want}`);
});

test("verOk: Gemfile ~> and npm ^", () => {
  assert.equal(S.verOk("3.2.9", "~>", "3.2"), true);
  assert.equal(S.verOk("4.0", "~>", "3.2"), false);
  assert.equal(S.verOk("3.2.5", "~>", "3.2.1"), true);
  assert.equal(S.verOk("3.3.1", "~>", "3.2.1"), false);
  assert.equal(S.verOk("22.3", "^", "22.1"), true);
  assert.equal(S.verOk("23", "^", "22"), false);
});

test("verOk: an OS package's epoch is not a version part (openssh-server 1:9.6p1 is 9.6p1)", () => {
  // Trivy's InstalledVersion of a Debian/RPM package carries the epoch; the package list has the upstream version
  assert.equal(S.verOk("1:9.6p1-3ubuntu13", ">=", "9"), true);
  assert.equal(S.verOk("1:9.6p1-3ubuntu13", "<", "9"), false);
  assert.equal(S.verOk("1:9.6p1-3ubuntu13", "=", "9.6"), true);
  assert.equal(S.verOk("2:8.2.3995-1ubuntu2", "<", "9"), true);
  assert.equal(S.verOk("1:2.4.57-5.el9", "@", "2.4"), true);
  // the same answers as the package list's version, for the same term
  for (const [op, want] of [[">=", "9"], ["<", "9.6.2"], [">", "9.6"], ["<=", "9.6.1"], ["@", "9"], ["^", "9"], ["~>", "9.5"]])
    assert.equal(S.verOk("1:9.6p1-3ubuntu13", op, want), S.verOk("9.6p1", op, want), `${op}${want}`);
  assert.equal(S.verOk("0:1.2", "@", "1.2"), true);
  assert.equal(S.verOk("10:2.0", "<", "3"), true);
  assert.equal(S.verOk("1:", ">=", "0"), false);              // an epoch alone is no version
  // no epoch: unchanged
  assert.equal(S.verOk("2.39-0ubuntu8.3", "<", "2.40"), true);
  assert.equal(S.verOk("10", ">=", "9"), true);
});

test("verOk: no version number never matches", () => {
  assert.equal(S.verOk("", ">=", "1"), false);
  assert.equal(S.verOk("latest", "<", "9"), false);
});

test("parseQuery: words and version terms, spaces around operators", () => {
  assert.deepEqual(S.parseQuery("AWS prod node >= 22 ruby~>3.2 rails@7.2"), [
    {text: "aws"}, {text: "prod"},
    {name: "node", op: ">=", ver: "22"}, {name: "ruby", op: "~>", ver: "3.2"}, {name: "rails", op: "@", ver: "7.2"},
  ]);
  assert.deepEqual(S.parseQuery("nodejs^22"), [{name: "node", op: "^", ver: "22"}]);
  assert.deepEqual(S.parseQuery("  "), []);
  assert.deepEqual(S.parseQuery("/srv/myapp/ 脆弱性"), [{text: "/srv/myapp/"}, {text: "脆弱性"}]);
});

test("ecoOf: package type of a vulnerability group -> runtime", () => {
  assert.equal(S.ecoOf({key: "vuln|vuln|npm|express"}), "node");
  assert.equal(S.ecoOf({key: "vuln|vuln|yarn|braces"}), "node");
  assert.equal(S.ecoOf({key: "vuln|vuln|bundler|rails"}), "ruby");
  assert.equal(S.ecoOf({key: "vuln|vuln|ubuntu|openssl"}), "ubuntu");
  assert.equal(S.ecoOf({key: "eol|eol|ruby|3.2"}), "");
  assert.equal(S.ecoOf({}), "");
});

test("parseHash / buildHash: round trip of the shared URL", () => {
  const st = {q: "node>=22 AWS prod", tab: "inv", invGroups: new Set(["サーバ", "AWS prod: Lambda"]), invOpen: "app01"};
  const h = S.buildHash(st);
  assert.ok(!h.includes("+"), "spaces are %20, not +");
  const back = S.parseHash("#" + h);
  assert.equal(back.q, st.q);
  assert.equal(back.tab, "inv");
  assert.deepEqual([...back.invGroups], ["サーバ", "AWS prod: Lambda"]);
  assert.equal(back.invOpen, "app01");
});

test("parseHash / buildHash: an app's own page (app=) on the 台帳 tab", () => {
  const st = {q: "", tab: "inv", invGroups: new Set(["kiz"]), invOpen: "kiz server", app: "/home/a/work/site"};
  const back = S.parseHash("#" + S.buildHash(st));
  assert.equal(back.app, "/home/a/work/site");
  assert.equal(back.invOpen, "kiz server");
  assert.equal(S.buildHash({...st, tab: "act"}), "");          // only on the 台帳 tab
  assert.equal(S.parseHash("#tab=inv&a=x").app, null);
});

test("appsOf: the apps a 対応 card is about (a place in a subfolder belongs to its app)", () => {
  const g = {places: [{asset: "app01", scope: "/srv/myapp"}, {asset: "app01", scope: "/srv/myapp/docker"},
                      {asset: "app01", scope: "/srv/other"}, {asset: "fn1", scope: ""}]};
  const dirs = {app01: ["/srv/myapp", "/srv/other", "/srv/my"]};
  assert.deepEqual(S.appsOf(g, a => dirs[a] || []),
    [{asset: "app01", dir: "/srv/myapp", name: "myapp"}, {asset: "app01", dir: "/srv/other", name: "other"}]);
  assert.deepEqual(S.appsOf({hosts: [{name: "x"}]}, () => []), []);
  // the name the 台帳 shows (with its repository), when known
  assert.deepEqual(S.appsOf(g, a => dirs[a] || [], (a, d) => d === "/srv/myapp" ? "mono/myapp" : ""),
    [{asset: "app01", dir: "/srv/myapp", name: "mono/myapp"}, {asset: "app01", dir: "/srv/other", name: "other"}]);
});

test("parseHash: defaults, unknown tab, old #q= links", () => {
  assert.deepEqual(S.parseHash(""), {q: "", tab: "act", invGroups: new Set(), invOpen: null, app: null, by: null, card: null});
  assert.equal(S.parseHash("#tab=evil").tab, "act");
  assert.equal(S.parseHash("#q=node%3E%3D18").q, "node>=18");
});

test("buildHash: groups and the open asset only on the 台帳 tab; empty state is empty", () => {
  assert.equal(S.buildHash({q: "", tab: "act", invGroups: new Set(["x"]), invOpen: "a"}), "");
  assert.equal(S.buildHash({q: "", tab: "trend", invGroups: new Set(), invOpen: null}), "tab=trend");
});

test("itemText: app objects are searchable by name, folder (with and without /) and URL", () => {
  const t = S.itemText({name: "myapp", dir: "/srv/myapp", url: "https://github.com/acme/myapp", secrets: 0});
  for (const part of ["myapp", "/srv/myapp", "/srv/myapp/", "https://github.com/acme/myapp"]) assert.ok(t.includes(part), part);
  assert.equal(S.itemText("0.0.0.0:22 sshd"), "0.0.0.0:22 sshd");
  assert.equal(S.itemText(null), "");
});

test("itemText: an app's Docker files and images are searchable too", () => {
  const t = S.itemText({name: "myapp", dir: "/srv/myapp", docker: {files: ["Dockerfile", "compose.yaml"], images: ["node:18-slim"]}});
  for (const part of ["Dockerfile", "compose.yaml", "node:18-slim"]) assert.ok(t.includes(part), part);
});

test("keepAssets: an asset stays when it matches itself or has a matching 対応 (badge and list agree)", () => {
  const map = [{name: "サーバ", hosts: [{name: "app01"}, {name: "app02"}]}, {name: "AWS prod: Lambda", hosts: [{name: "fn1"}]}];
  const out = S.keepAssets(map, n => n === "fn1", new Set(["app01"]));
  assert.deepEqual(out.map(r => [r.name, r.hosts.map(h => h.name)]), [["サーバ", ["app01"]], ["AWS prod: Lambda", ["fn1"]]]);
});

test("groupPorts: one row per port, service name, who can reach it", () => {
  const rows = S.groupPorts(["0.0.0.0:22 sshd", "[::]:22", "127.0.0.53%lo:53", "10.0.0.1:53", "127.0.0.1:5432 postgres",
    "[::1]:5432", "*:8083", "garbage"]);
  assert.deepEqual(rows.map(r => r.port), ["22", "53", "5432", "8083"]);
  const by = Object.fromEntries(rows.map(r => [r.port, r]));
  assert.deepEqual(by["22"], {port: "22", name: "ssh / sshd", scope: "全体", addrs: ["0.0.0.0", "[::]"]});
  assert.equal(by["53"].scope, "特定の IP");
  assert.deepEqual(by["53"].addrs, ["127.0.0.53", "10.0.0.1"]);
  assert.equal(by["5432"].scope, "この中だけ");
  assert.equal(by["5432"].name, "postgresql / postgres");
  assert.equal(by["8083"].scope, "全体");
  assert.equal(by["8083"].name, "");
});

test("scoreOk: CVSS scores compare as numbers (cvss>=9, cvss>9 includes 9.8)", () => {
  const cases = [
    [9.8, ">=", "9", true], [8.9, ">=", "9", false], [9.8, ">", "9", true], [9, ">", "9", false],
    [6.5, "<", "7", true], [7, "<=", "7", true], [7.5, "=", "7.5", true], [7.5, "@", "7", false],
  ];
  for (const [have, op, want, ok] of cases) assert.equal(S.scoreOk(have, op, want), ok, `${have} ${op} ${want}`);
  assert.equal(S.scoreOk(null, ">=", "0"), false);         // no score: never matches
  assert.equal(S.scoreOk(9.8, "~>", "9"), false);
});

test("parseQuery: cvss>=9 is a score term", () => {
  assert.deepEqual(S.parseQuery("cvss >= 9 CVSS<7.5"), [{name: "cvss", op: ">=", ver: "9"}, {name: "cvss", op: "<", ver: "7.5"}]);
});

test("pathParts: a long app name breaks after each / (not inside a folder name)", () => {
  assert.deepEqual(S.pathParts("sample/internal-backend-api/apollo-server"), ["sample/", "internal-backend-api/", "apollo-server"]);
  assert.deepEqual(S.pathParts("front"), ["front"]);
  assert.deepEqual(S.pathParts(""), [""]);
});

test("hotspots: servers and apps with the most serious problems first, counted per level and kind", () => {
  const groups = [
    {level: "critical", kind: "down", hosts: [{name: "db01"}], places: []},                          // Zabbix: per server
    {level: "high", kind: "vuln", hosts: [{name: "app01"}],
     places: [{asset: "app01", scope: "/srv/front"}, {asset: "app01", scope: "/srv/front/docker"},  // one app, two places
              {asset: "app01", scope: ""}]},                                                         // the server itself
    {level: "high", kind: "secret", hosts: [{name: "app01"}], places: [{asset: "app01", scope: "/srv/front"}]},
    {level: "warning", kind: "eol", hosts: [{name: "web01"}], places: [{asset: "web01", scope: ""}]},
  ];
  const dirs = {app01: ["/srv/front"]};
  const rows = S.hotspots(groups, a => dirs[a] || [], (a, d) => d === "/srv/front" ? "repo/front" : "");
  assert.deepEqual(rows.map(r => [r.type, r.name, r.asset]),
    [["server", "db01", "db01"], ["app", "repo/front", "app01"], ["server", "app01", "app01"], ["server", "web01", "web01"]]);
  assert.equal(rows[1].dir, "/srv/front");
  assert.deepEqual(rows[1].counts, {critical: [], high: [["vuln", 2], ["secret", 1]], warning: []});
  assert.deepEqual(rows[0].counts.critical, [["down", 1]]);
});

test("hotspots: each place counts at its own level, not at the group's highest", () => {
  // one vulnerability key: Critical in app A, only High in app B
  const groups = [{level: "critical", kind: "vuln", hosts: [{name: "app01"}],
                   places: [{asset: "app01", scope: "/srv/a", level: "critical"}, {asset: "app01", scope: "/srv/b", level: "high"}]}];
  const rows = S.hotspots(groups, () => ["/srv/a", "/srv/b"], () => "");
  const b = rows.find(r => r.dir === "/srv/b");
  assert.deepEqual(b.counts, {critical: [], high: [["vuln", 1]], warning: []});
  assert.equal(rows[0].dir, "/srv/a");
});

test("hotspots: a place without a known app folder counts for its server", () => {
  const groups = [{level: "high", kind: "config", hosts: [{name: "app01"}], places: [{asset: "app01", scope: "/opt/x"}]}];
  assert.deepEqual(S.hotspots(groups, () => [], () => "").map(r => [r.type, r.name]), [["server", "app01"]]);
});

test("badgeTitle: each tab says what its number counts", () => {
  // 対応 counts kinds of problems (one row per kind across places), 台帳 counts places (2026-11-14)
  assert.equal(S.badgeTitle("act", 184), "問題の種類 184（同じ問題は場所をまたいで 1 行）");
  assert.equal(S.badgeTitle("eol", 21), "期限が過ぎたものの種類 21（半年以内・1 年以内はページにだけ出す）");
  assert.equal(S.badgeTitle("inv", 71), "問題のある場所 71（サーバ・関数など 1 つずつ）");
  assert.equal(S.badgeTitle("trend", 0), "増え続けているグラフ 0");
  assert.equal(S.badgeTitle("inv", null), "");
});

test("cvssOf: the highest CVSS of the places a card shows", () => {
  assert.equal(S.cvssOf({kind: "vuln", places: [{cvss: 7.5}, {cvss: 9.8}, {cvss: null}]}), 9.8);
  assert.equal(S.cvssOf({kind: "vuln", places: [{cvss: null}]}), null);
  assert.equal(S.cvssOf({kind: "eol", places: [{cvss: 9}]}), null);      // only vulnerabilities have one
  assert.equal(S.cvssOf({kind: "vuln"}), null);
});

test("badgeUnit: the unit of each tab's number", () => {
  assert.deepEqual(["act", "trend", "eol", "inv"].map(S.badgeUnit), ["種類", "件", "種類", "か所"]);
});

test("hasCondition: a search with a version or score condition", () => {
  assert.equal(S.hasCondition(S.parseQuery("cvss>=9")), true);
  assert.equal(S.hasCondition(S.parseQuery("app01 node>=22")), true);
  assert.equal(S.hasCondition(S.parseQuery("app01")), false);
});

test("containersOf: the running containers a card is about (they are in no app folder)", () => {
  const g = {places: [{scope: "/srv/db"}, {scope: ""}, {scope: ""}],
             wheres: ["/srv/db/Dockerfile（postgres:14.3）", "コンテナ kiz-zabbix-db-1（postgres:18.6）", "コンテナ kiz-zabbix-db-1（postgres:18.6）"]};
  assert.deepEqual(S.containersOf(g), ["kiz-zabbix-db-1"]);
  assert.deepEqual(S.containersOf({places: [], wheres: []}), []);
  assert.deepEqual(S.containersOf({}), []);
  // the same container name on two servers: collect.py names the server in front of each (2026-11-16)
  assert.deepEqual(S.containersOf({wheres: ["app01: コンテナ web（nginx:1.27）", "app02: コンテナ web（nginx:1.27）"]}), ["web"]);
});

test("eolBadge: the 期限 tab counts only what is past its end (Critical)", () => {
  const gs = [{kind: "eol", level: "critical"}, {kind: "eol", level: "high"}, {kind: "eol", level: "warning"},
              {kind: "eol", level: "critical"}, {kind: "vuln", level: "critical"}];
  assert.equal(S.eolBadge(gs), 2);
  assert.equal(S.eolBadge([{kind: "eol", level: "high"}]), 0);
});

test("hostsByGroup: a server named like an Object property is in no group, not a crash", () => {
  // server names come from Zabbix and the scans: "constructor" must not read Object.prototype's
  const g = S.hostsByGroup([{name: "constructor"}, {name: "toString"}, {name: "app01"}], {app01: "サーバ"});
  assert.deepEqual(g, [["サーバ", ["app01"]], ["", ["constructor", "toString"]]]);
});

test("hostsByGroup: a card's places under their 台帳 group (which AWS account, which servers)", () => {
  const rowOf = {"fn-a": "AWS stg: Lambda", "fn-b": "AWS main: Lambda", "fn-c": "AWS stg: Lambda", app01: "サーバ"};
  assert.deepEqual(S.hostsByGroup([{name: "fn-c"}, {name: "app01"}, {name: "fn-a"}, {name: "fn-b"}, {name: "x"}], rowOf),
    [["AWS main: Lambda", ["fn-b"]], ["AWS stg: Lambda", ["fn-a", "fn-c"]], ["サーバ", ["app01"]], ["", ["x"]]]);
});

test("scanNameOf: the name a server's commands use is the scan's, not the display name", () => {
  assert.equal(S.scanNameOf({name: "App One", scan: "app01"}, "App One"), "app01");
  assert.equal(S.scanNameOf({name: "kiz server", scan: "kiz server"}, "kiz server"), "kiz server");
  assert.equal(S.scanNameOf(undefined, "app01"), "app01");                       // not on the map: as given
  assert.equal(S.scanNameOf({name: "x", scan: 3}, "x"), "x");                     // not a name
});

test("secretScanCmd: only kiz server has a command that looks for secrets in its apps", () => {
  // the app's folder too: without one, ./kiz scan checks only the OS and reads no app
  assert.equal(S.secretScanCmd("kiz server", "/srv/app"), "./kiz scan kiz-server /srv/app");
  assert.equal(S.secretScanCmd("kiz server", "/srv/a\u0003\nb"), "");   // a name that acts on the terminal: no command
  assert.equal(S.secretScanCmd("kiz server", "/srv/my app"), "./kiz scan kiz-server '/srv/my app'");   // quoted
  assert.equal(S.secretScanCmd("kiz server", "/srv/it's"), "./kiz scan kiz-server '/srv/it'\\''s'");
  // a target: --secrets sends no app files any more, so no command would look
  assert.equal(S.secretScanCmd("worker01", "/srv/app"), "");
});

test("leakOf: an app's secrets, and whether kiz can look again", () => {
  const AGENT = "秘密の値：未検査（対象サーバの上で調べる kiz agent を準備中）";
  // kiz server looks every time: as it is now, with the command when never looked at
  assert.deepEqual(S.leakOf(null, "kiz server", "/srv/a"),
    {tone: "muted", t: "秘密の値：未検査。検査するコマンド：./kiz scan kiz-server /srv/a", cmd: "./kiz scan kiz-server /srv/a"});
  assert.deepEqual(S.leakOf(0, "kiz server", "/srv/a"), {tone: "ok", t: "秘密の値：見つかりませんでした", cmd: ""});
  assert.deepEqual(S.leakOf(3, "kiz server", "/srv/a"), {tone: "high", t: "秘密の値：3 か所", cmd: ""});
  // a target: never looked at, no command; an earlier scan's count is no reading of today, so not green
  assert.deepEqual(S.leakOf(null, "app01", "/srv/a"), {tone: "muted", t: AGENT, cmd: ""});
  assert.deepEqual(S.leakOf(undefined, "app01", "/srv/a"), {tone: "muted", t: AGENT, cmd: ""});
  assert.deepEqual(S.leakOf(0, "app01", "/srv/a"),
    {tone: "muted", t: "秘密の値：見つかりませんでした（前の検査の結果。kiz は今は確かめ直せない）", cmd: ""});
  assert.deepEqual(S.leakOf(3, "app01", "/srv/a"),
    {tone: "muted", t: "秘密の値：3 か所（前の検査の結果。kiz は今は確かめ直せない）", cmd: ""});
});

test("hotspots: one danger score per place (Critical 10, High 3, 注意 1), the highest first", () => {
  // a count per level did not say which place is worse: 1 Critical, or 10 High? (2026-11-14)
  const g = (level, asset, n) => Array.from({length: n}, () => ({level, kind: "vuln", hosts: [{name: asset}], places: [{asset, scope: ""}]}));
  const rows = S.hotspots([...g("critical", "a", 1), ...g("high", "b", 10), ...g("warning", "c", 2), ...g("high", "c", 1)], () => []);
  assert.deepEqual(rows.map(r => [r.name, r.score]), [["b", 30], ["a", 10], ["c", 5]]);
  assert.equal(rows[0].worst, "high");
  assert.equal(rows[1].worst, "critical");
  assert.equal(rows[2].worst, "high");
});

test("hotspots: a place whose problems are below 注意 is not listed", () => {
  const rows = S.hotspots([{level: "info", kind: "other", hosts: [{name: "quiet"}], places: [{asset: "quiet", scope: ""}]}], () => []);
  assert.deepEqual(rows, []);
});

test("levelCounts: the bar counts problems (a card's places), not the servers they are on", () => {
  // cvss>=9: 31 kinds on 2 servers said "Critical 2 か所" (2026-11-14)
  const groups = [{level: "critical", count: 25}, {level: "critical", count: 3}, {level: "high", count: 4}, {level: "warning", count: 1}];
  assert.deepEqual(S.levelCounts(groups), {critical: 28, high: 4, warning: 1});
  assert.deepEqual(S.levelCounts([]), {critical: 0, high: 0, warning: 0});
});

test("monitorRows: what kiz server receives from a server, and the command that adds what is missing", () => {
  const m = S.monitorRows({wazuh: "none", zabbix: "available"}, "app01", "2026-11-14");
  assert.deepEqual(m.rows.map(r => [r.label, r.ok]), [
    // named by the agent: the check says the agent arrives, not that the OS settings are fine (2026-11-15)
    ["Wazuh エージェント（侵入検知・OS の設定の検査）", false], ["Zabbix エージェント（死活・負荷）", true],
    ["kiz agent（アプリの検査）", null]]);
  assert.match(m.rows[0].text, /エージェントなし/);
  assert.match(m.rows[0].at, /^最終更新日：2026-11-14（検査のとき）$/);   // Wazuh's word is the scan's: say when
  assert.match(m.rows[2].text, /まだ無い/);
  assert.equal(m.cmd, "./kiz scan app01");
  assert.equal(S.monitorRows({wazuh: "active", zabbix: "available"}, "app01", "").cmd, "");
  assert.equal(S.monitorRows({wazuh: "active", zabbix: "pending"}, "app01", "").cmd, "");   // registered, data soon
  const z = S.monitorRows({wazuh: "active", zabbix: "none"}, "app01", "");                   // Zabbix's alone missing
  assert.deepEqual(z.rows.slice(0, 2).map(r => r.ok), [true, false]);
  assert.equal(z.cmd, "./kiz scan app01");
  assert.equal(S.monitorRows({wazuh: "stopped", zabbix: "none"}, "kiz server", "").cmd, "./kiz install");
  assert.equal(S.monitorRows({wazuh: "none", zabbix: "none"}, "a b", "").cmd, "./kiz scan 'a b'");
  assert.equal(S.monitorRows(null, "app01", ""), null);              // an older scan: not known
});

test("monitorRows: every row says its 最終更新日 the same way, apart from what it says of the agent", () => {
  // 2026-11-15, the user: the check already says it arrives; the time is called 最終更新日, and the three rows
  // give it in one place, so the times line up
  const at = Date.UTC(2026, 10, 15, 11, 5) / 1000;
  const pad = n => String(n).padStart(2, "0");
  const shown = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const heard = shown(new Date(at * 1000));
  const scanned = shown(new Date("2026-11-15T19:30:00+09:00"));
  const m = S.monitorRows({wazuh: "active", zabbix: "available", zabbixAt: at}, "app01", "2026-11-15T19:30:00+09:00");
  assert.deepEqual(m.rows.map(r => r.at), [
    `最終更新日：${scanned}（検査のとき）`,     // Wazuh's word is the scan's: so is its time
    `最終更新日：${heard}`,                    // Zabbix's: when its agent's newest value came
    `最終更新日：${scanned}（検査のとき）`]);   // the apps are read by the scan
  assert.deepEqual(m.rows.map(r => r.text), ["", "", "まだ無い（今は ./kiz scan が SSH で読む）"]);
  for (const r of m.rows) assert.doesNotMatch(r.text, /最終更新日|検査のとき/);
  // the ✓ is hidden from screen readers (aria-hidden): a row that shows no word says it to them alone, once
  assert.deepEqual(m.rows.map(r => r.said), ["届いている", "届いている", ""]);
  // a stopped agent: what is wrong in the text, since when in the time
  const st = S.monitorRows({wazuh: "active", zabbix: "stopped", zabbixAt: at}, "app01", "").rows[1];
  assert.deepEqual([st.text, st.at], ["登録はあるが届いていない", `最終更新日：${heard}`]);
  // without a time (Zabbix kept no value yet, no scan time): no made-up time
  const none = S.monitorRows({wazuh: "active", zabbix: "available"}, "app01", "").rows;
  assert.deepEqual(none.map(r => r.at), ["", "", ""]);
  assert.equal(none[1].text, "届いている");
});

test("monitorRows: could not be checked is no missing agent", () => {
  const m = S.monitorRows({wazuh: "unknown", zabbix: "available"}, "app01", "");
  assert.equal(m.rows[0].ok, null);
  assert.equal(m.cmd, "");
});

test("monitorRows: a scan stored with its day only shows the day, not a made-up 09:00", () => {
  // new Date("2026-11-14") is midnight UTC: 09:00 in Japan, a time no scan had (2026-11-15 review)
  const m = S.monitorRows({wazuh: "active", zabbix: "none"}, "app01", "2026-11-14");
  assert.equal(m.rows[0].at, "最終更新日：2026-11-14（検査のとき）");
});

test("parseHash / buildHash: who found it (by) and the open card (c) stay on 対応 only", () => {
  // the ledger's "Wazuh / Zabbix が見つけたもの" links narrow 対応 to one tool; a card opened from the ledger stays open
  const back = S.parseHash("#" + S.buildHash({tab: "act", q: "app01", by: "wazuh", card: "config|config|sca|ssh-root"}));
  assert.equal(back.by, "wazuh");
  assert.equal(back.card, "config|config|sca|ssh-root");
  assert.equal(S.parseHash("#by=<script>").by, null);                        // only the three tools
  assert.equal(S.buildHash({tab: "inv", q: "app01", by: "wazuh", card: "x"}).includes("by="), false);
  assert.equal(S.buildHash({tab: "inv", q: "app01", by: "wazuh", card: "x"}).includes("c="), false);
});

test("toolLinks: Wazuh's and Zabbix's own pages of a server, through the tunnel only", () => {
  const links = {dashboard: "http://localhost:5490", zabbix: "http://localhost:5491", wazuh: "http://localhost:5492"};
  const t = S.toolLinks({hostname: "localhost", port: "15490"}, links, "10084", "003");   // the dev EC2's tunnel: +1, +2
  assert.equal(t.zabbix, "http://localhost:15491/zabbix.php?action=problem.view&filter_set=1&hostids%5B%5D=10084");
  assert.equal(t.wazuh, "http://localhost:15492/app/endpoints-summary#/agents?tab=welcome&agent=003");
  // ports set apart in .env: the same distance from the dashboard's port
  const moved = {dashboard: "http://localhost:8000", zabbix: "http://localhost:9000", wazuh: "http://localhost:9500"};
  assert.match(S.toolLinks({hostname: "127.0.0.1", port: "8000"}, moved, "1", "1").zabbix, /^http:\/\/127\.0\.0\.1:9000\//);
  assert.match(S.toolLinks({hostname: "::1", port: "5490"}, links, "1", "1").zabbix, /^http:\/\/\[::1\]:5491\//);
  // shared through Cloudflare (or anything not this machine): the tools' screens are not there
  assert.deepEqual(S.toolLinks({hostname: "kiz.example.com", port: ""}, links, "1", "1"), {zabbix: null, wazuh: null});
  // an id kiz does not know, or not digits: no link
  assert.deepEqual(S.toolLinks({hostname: "localhost", port: "5490"}, links, "", "../x"), {zabbix: null, wazuh: null});
});

test("assetGroups: one server's 対応, most serious first, and its count per level", () => {
  const g = (id, level, title, hosts, places) => ({id, key: id, level, title, count: 9, hosts: hosts.map(name => ({name})), places});
  const groups = [g("a", "warning", "w", ["app01"]), g("b", "critical", "c2", ["app01", "web01"]),
    g("c", "high", "h", ["web01"]), g("d", "critical", "c1", [], [{asset: "app01"}, {asset: "app01"}]), g("e", "high", "h2", ["app01"])];
  const r = S.assetGroups(groups, "app01");
  assert.deepEqual(r.list.map(x => x.id), ["d", "b", "e", "a"]);              // level, then title
  assert.deepEqual(r.levels, {critical: 2, high: 1, warning: 1});             // this server's cards, not every server's places
});

test("assetGroups: a card is another server's when its servers are named and this one is not among them", () => {
  // the scan name of one server ("app02") can be the display name of another: places hold scan names, the
  // server list and the ledger hold display names (2026-11-15 review)
  const g = {id: "x", level: "high", title: "t", hosts: [{name: "db02"}], places: [{asset: "app02"}]};
  assert.deepEqual(S.assetGroups([g], "app02").list, []);
  assert.deepEqual(S.assetGroups([g], "db02").list.map(x => x.id), ["x"]);
});

test("hotHeader: 問題の多い場所トップ10, and how many it shows once opened in full", () => {
  // 2026-11-15, the user: the header is "問題の多い場所トップ10"
  assert.equal(S.HOT_CAP, 10);
  assert.equal(S.hotHeader(25, false), "問題の多い場所トップ10");
  assert.equal(S.hotHeader(25, true), "問題の多い場所（全 25 か所）");   // no longer the top 10
  assert.equal(S.hotHeader(4, true), "問題の多い場所トップ10");          // all of them fit: nothing was opened
});

test("pkgHit: an OS package by its name, or by its name and version", () => {
  const pkgs = [["nginx", "1.24.0"], ["openssh-server", "9.6p1"], ["libc6", "2.39"]];
  const q = s => S.parseQuery(s)[0];
  assert.equal(S.pkgHit(pkgs, q("nginx")), true);
  assert.equal(S.pkgHit(pkgs, q("NGINX")), true);
  assert.equal(S.pkgHit(pkgs, q("ngin")), false);                 // a whole name, not part of one (libc6, libcap2)
  assert.equal(S.pkgHit(pkgs, q("nginx>=1.24")), true);
  assert.equal(S.pkgHit(pkgs, q("nginx<1.24")), false);
  assert.equal(S.pkgHit(pkgs, q("openssh-server<9.7")), true);
  assert.equal(S.pkgHit(pkgs, q("apache2")), false);
  assert.equal(S.pkgHit(pkgs, q("cvss>=9")), false);              // a score, not a package
  assert.equal(S.pkgHit(undefined, q("nginx")), false);           // not loaded yet, or a server with none
});

test("pkgHit: the names the search treats as one (nodejs and node, postgresql and postgres)", () => {
  const pkgs = [["node", "18.19.1"], ["postgres", "16.4"]];       // /api/packages names them like the rest
  const q = s => S.parseQuery(s)[0];
  assert.equal(S.pkgHit(pkgs, q("nodejs")), true);
  assert.equal(S.pkgHit(pkgs, q("node")), true);
  assert.equal(S.pkgHit(pkgs, q("postgresql")), true);
  assert.equal(S.pkgHit(pkgs, q("nodejs>=18")), true);
});

test("pkgsOf: a server's packages by the name it was scanned by, never another server's", () => {
  const all = JSON.parse('{"app01": [["nginx", "1"]], "web": [["apache2", "2"]], "__proto__": [["x", "1"]]}');
  assert.deepEqual(S.pkgsOf(all, {name: "App 01", scan: "app01"}), [["nginx", "1"]]);
  // shown as "web" but scanned as web-old, which has no list: not the packages of the server scanned as "web"
  assert.equal(S.pkgsOf(all, {name: "web", scan: "web-old"}), null);
  assert.equal(S.pkgsOf(all, {name: "x", scan: "constructor"}), null);   // not the object's own property
  assert.deepEqual(S.pkgsOf(all, {name: "x", scan: "__proto__"}), [["x", "1"]]);   // a server scanned by that name
  assert.equal(S.pkgsOf(null, {name: "app01", scan: "app01"}), null);
  assert.equal(S.pkgsOf(all, undefined), null);
});

test("pkgsStale: loaded once a search starts, again after 10 minutes, after a failure in 1 minute", () => {
  assert.equal(S.pkgsStale([], 0, 1e6), false);                   // no search: never loaded
  assert.equal(S.pkgsStale([{text: "nginx"}], 0, 1e6), true);
  assert.equal(S.pkgsStale([{text: "nginx"}], 1e6, 1e6 + 599999), false);
  assert.equal(S.pkgsStale([{text: "nginx"}], 1e6, 1e6 + 600000), true);
  assert.equal(S.pkgsStale([{text: "nginx"}], 1e6, 1e6 + 59999, true), false);
  assert.equal(S.pkgsStale([{text: "nginx"}], 1e6, 1e6 + 60000, true), true);
});

test("pkgNote: says when the packages could not be searched, never an empty result as if none had them", () => {
  const q = s => S.parseQuery(s);
  const srv = (name, extra = {}) => ({name, scan: name, info: {"種類": "サーバ"}, ...extra});
  const map = [{name: "サーバ", hosts: [srv("app01"), srv("app02"), srv("zbx", {info: {"種類": "サーバ（Zabbix で監視）"}})]},
               {name: "AWS prod", hosts: [{name: "i-1", scan: "i-1", info: {"種類": "EC2"}},
                                          {name: "fn", scan: "fn", info: {"種類": "Lambda"}}]}];
  const pkgs = {app01: [["nginx", "1.24.0"]], app02: []};
  const at = new Date(2026, 10, 19, 9, 5).getTime();
  assert.equal(S.pkgNote({terms: [], map}), "");                                  // no search
  assert.equal(S.pkgNote({terms: q("cvss>=9"), map}), "");                         // a score, not a package
  assert.match(S.pkgNote({terms: q("nginx"), map, loading: true}), /読み込んでいます/);
  assert.match(S.pkgNote({terms: q("nginx"), map, failed: true}), /読めませんでした.*探せていません/);
  assert.match(S.pkgNote({terms: q("nginx"), map, pkgs, failed: true, okAt: at}), /読み直せませんでした.*9:05/);
  // the servers (scanned, Zabbix, EC2) without a list; not a Lambda, not a server with an empty list
  const note = S.pkgNote({terms: q("nginx"), map, pkgs});
  assert.match(note, /2 台/);
  assert.match(note, /zbx/);
  assert.match(note, /i-1/);
  assert.doesNotMatch(note, /fn|app02/);
  assert.equal(S.pkgNote({terms: q("nginx"), map: [map[0]].map(r => ({...r, hosts: r.hosts.slice(0, 2)})), pkgs}), "");
  const many = [{name: "サーバ", hosts: Array.from({length: 7}, (_, i) => srv("s" + i))}];
  assert.match(S.pkgNote({terms: q("nginx"), map: many, pkgs: {}}), /s0、s1、s2、s3、s4 ほか 2 台/);
});

test("chooseLang: the viewer's own choice, else kiz server's (empty)", () => {
  assert.equal(S.chooseLang("en"), "en");
  assert.equal(S.chooseLang("ja"), "ja");
  for (const x of [null, undefined, "", "fr", "EN"]) assert.equal(S.chooseLang(x), "");
});

test("stateUrl: asks for the language only when the viewer chose one", () => {
  assert.equal(S.stateUrl("en"), "/api/state?lang=en");
  assert.equal(S.stateUrl(""), "/api/state");
});

test("latestLoader: an answer for a language switched away from is not shown, the latest one is", async () => {
  const waits = {};
  const fetchFor = lang => new Promise(ok => { waits[lang] = () => ok({lang}); });
  const load = S.latestLoader(fetchFor);
  const first = load(() => "ja");            // asked in Japanese, then the viewer switches to English
  const second = load(() => "en");
  waits.ja();                                // the Japanese answer comes late
  await new Promise(r => setTimeout(r, 0));
  waits.en();
  assert.deepEqual(await first, {lang: "en"});
  assert.deepEqual(await second, {lang: "en"});
});

test("latestLoader: an older ask that fails does not replace the latest answer", async () => {
  const waits = {};
  const fetchFor = lang => new Promise((ok, no) => { waits[lang] = [ok, no]; });
  const load = S.latestLoader(fetchFor);
  const first = load(() => "ja");
  const second = load(() => "en");
  waits.en[0]({lang: "en"});
  waits.ja[1](new Error("old"));
  assert.deepEqual(await second, {lang: "en"});
  assert.deepEqual(await first, {lang: "en"});
});

test("hostFlags: settings worth a second look, shown next to the name, each once", () => {
  assert.deepEqual(S.hostFlags({"外部公開": "はい（0.0.0.0/0）", "暗号化": "いいえ"}), ["外部公開", "暗号化なし"]);
  // a scan's kernel row, or the kiz agent's restart row: one tag either way
  assert.deepEqual(S.hostFlags({"カーネル": "6.8.0-49-generic（再起動待ち: 6.8.0-51-generic）"}), ["再起動待ち"]);
  assert.deepEqual(S.hostFlags({"再起動待ち": "あり（libc6）"}), ["再起動待ち"]);
  assert.deepEqual(S.hostFlags({"カーネル": "6.8（再起動待ち: 6.9）", "再起動待ち": "あり"}), ["再起動待ち"]);
  // not known is no tag (the ledger row says why), and neither is "no"
  assert.deepEqual(S.hostFlags({"再起動待ち": "分かりません（needs-restarting がありません）"}), []);
  assert.deepEqual(S.hostFlags({"再起動待ち": "なし"}), []);
  assert.deepEqual(S.hostFlags({}), []);
});

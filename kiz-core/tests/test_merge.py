"""A scan replaces only what it looked at: findings.merge_host / merge_aws."""

import datetime as dt
import unittest

from kiz_core import findings

TODAY = dt.date(2026, 11, 15)
OLD = "2026-10-01T09:00:00+09:00"
NOW = "2026-11-15T09:00:00+09:00"


def app_item(app, key, **more):
    return {"id": f"{app}|{key}", "kind": key.split("|")[0], "level": "high", "asset": "app01", "key": key,
            "app": app, **more}


def host(collected, findings_=(), inventory=(), apps=(), scan=None):
    res = {"source": "app01", "collected": collected, "findings": list(findings_), "inventory": list(inventory),
           "assets": [{"name": "app01", "info": {"アプリ": [dict(a) for a in apps], "OS": "x"}}]}
    if scan is not None:
        res["scan"] = scan
    return res


def keys(res):
    return sorted(f["id"] for f in res["findings"])


def app_dirs(res):
    return sorted(a["dir"] for a in res["assets"][0]["info"]["アプリ"])


class MergeHostTest(unittest.TestCase):
    def previous(self):
        return host(OLD,
                    [app_item("/srv/a", "vuln|bundler|rails"), app_item("/srv/b", "vuln|npm|x"),
                     {"id": "os", "kind": "vuln", "level": "high", "key": "vuln|apt|openssl"}],
                    [{"product": "rails", "app": "/srv/a", "end": "2027-10-10", "days": 0, "level": "ok"},
                     {"product": "ubuntu", "end": "2027-06-01", "level": "warning"}],
                    [{"dir": "/srv/a", "checked": OLD}, {"dir": "/srv/b", "checked": OLD}])

    def test_apps_outside_the_scanned_folders_are_kept_and_the_host_part_is_new(self):
        new = host(NOW, [app_item("/srv/b", "vuln|npm|y"), {"id": "os2", "kind": "vuln", "level": "high", "key": "k"}],
                   [{"product": "ubuntu", "end": "2027-06-01", "level": "warning"}],
                   [{"dir": "/srv/b"}], scan={"roots": ["/srv/b"]})
        r = findings.merge_host(self.previous(), new, TODAY)
        self.assertEqual(keys(r), ["/srv/a|vuln|bundler|rails", "/srv/b|vuln|npm|y", "os2"])
        self.assertEqual(sorted(i["product"] for i in r["inventory"]), ["rails", "ubuntu"])
        self.assertEqual(app_dirs(r), ["/srv/a", "/srv/b"])
        self.assertNotIn("scan", r)                                   # what was read is not stored

    def test_each_app_says_when_it_was_checked(self):
        new = host(NOW, [app_item("/srv/b", "vuln|npm|y")], apps=[{"dir": "/srv/b"}], scan={"roots": ["/srv/b"]})
        r = findings.merge_host(self.previous(), new, TODAY)
        checked = {a["dir"]: a["checked"] for a in r["assets"][0]["info"]["アプリ"]}
        self.assertEqual(checked, {"/srv/a": OLD, "/srv/b": NOW})
        self.assertEqual({f["id"]: f.get("checked") for f in r["findings"]},
                         {"/srv/a|vuln|bundler|rails": OLD, "/srv/b|vuln|npm|y": NOW})

    def test_without_folders_every_app_is_kept(self):
        r = findings.merge_host(self.previous(), host(NOW, scan={"roots": []}), TODAY)
        self.assertEqual(keys(r), ["/srv/a|vuln|bundler|rails", "/srv/b|vuln|npm|x"])
        self.assertEqual(app_dirs(r), ["/srv/a", "/srv/b"])

    def test_the_os_packages_are_kept_when_a_scan_could_not_read_them(self):
        # a scan that read no package list does not say the server has none: the last list, and since when
        old = self.previous()
        old["assets"][0]["packages"] = [["nginx", "1.24.0"]]
        r = findings.merge_host(old, host(NOW, scan={"roots": []}), TODAY)
        self.assertEqual(r["assets"][0]["packages"], [["nginx", "1.24.0"]])
        self.assertIn("2026-10-01", r["assets"][0]["info"]["パッケージ"])
        # read again: the new list, and nothing said
        new = host(NOW, scan={"roots": []})
        new["assets"][0]["packages"] = [["apache2", "2.4"]]
        r = findings.merge_host(old, new, TODAY)
        self.assertEqual(r["assets"][0]["packages"], [["apache2", "2.4"]])
        self.assertNotIn("パッケージ", r["assets"][0]["info"])
        # kept again by the next scan that cannot read them: still the date it was read
        again = findings.merge_host(r := findings.merge_host(old, host(NOW, scan={"roots": []}), TODAY),
                                    host("2026-11-20T09:00:00+09:00", scan={"roots": []}), TODAY)
        self.assertIn("2026-10-01", again["assets"][0]["info"]["パッケージ"])
        # never had a list: none
        self.assertNotIn("packages", findings.merge_host(self.previous(), host(NOW, scan={"roots": []}), TODAY)["assets"][0])

    def test_an_app_gone_from_a_scanned_folder_is_gone(self):
        r = findings.merge_host(self.previous(), host(NOW, scan={"roots": ["/srv"]}), TODAY)
        self.assertEqual(keys(r), [])
        self.assertEqual(app_dirs(r), [])

    def test_the_root_folder_covers_every_app(self):
        r = findings.merge_host(self.previous(), host(NOW, scan={"roots": ["/"]}), TODAY)
        self.assertEqual(app_dirs(r), [])

    def test_a_folder_covers_only_what_is_inside_it(self):
        prev = host(OLD, [app_item("/srv/ab", "vuln|npm|x")], apps=[{"dir": "/srv/ab", "checked": OLD}])
        for root in ("/srv/a", "/srv/a/"):
            r = findings.merge_host(prev, host(NOW, scan={"roots": [root]}), TODAY)
            self.assertEqual(app_dirs(r), ["/srv/ab"], root)

    def test_an_app_deeper_than_the_scan_looks_is_kept(self):
        # scan-host.sh finds lock files 6 levels down and never inside node_modules, vendor, ...: an app given
        # directly before, out of that reach, was not looked at by a scan of a folder above it
        deep = "/srv/1/2/3/4/5/6/app"
        inside = "/srv/x/vendor/app"
        prev = host(OLD, [app_item(deep, "vuln|npm|x"), app_item(inside, "vuln|npm|x"), app_item("/srv/1/2/3/4/5", "vuln|npm|x")],
                    apps=[{"dir": deep}, {"dir": inside}, {"dir": "/srv/1/2/3/4/5"}])
        r = findings.merge_host(prev, host(NOW, scan={"roots": ["/srv"]}), TODAY)
        self.assertEqual(app_dirs(r), [deep, inside])                       # depth 5 was in reach: read, gone
        r = findings.merge_host(prev, host(NOW, scan={"roots": [deep]}), TODAY)
        self.assertNotIn(deep, app_dirs(r))                                 # given itself: read

    def test_an_app_in_a_folder_the_scan_could_not_read_is_kept(self):
        # folders the SSH user may not open, and --skip: nobody looked, so nothing there is replaced
        new = host(NOW, scan={"roots": ["/srv"], "unread": ["/srv/a"]})
        r = findings.merge_host(self.previous(), new, TODAY)
        self.assertEqual(app_dirs(r), ["/srv/a"])
        self.assertEqual(keys(r), ["/srv/a|vuln|bundler|rails"])

    def test_secrets_are_kept_when_this_scan_did_not_look_for_them(self):
        prev = host(OLD, [app_item("/srv/a", "secret|aws"), app_item("/srv/gone", "secret|aws")],
                    apps=[{"dir": "/srv/a", "secrets": 1, "checked": OLD}, {"dir": "/srv/gone", "secrets": 1}])
        new = host(NOW, apps=[{"dir": "/srv/a", "secrets": None}], scan={"roots": ["/srv"], "secrets": False})
        r = findings.merge_host(prev, new, TODAY)
        self.assertEqual(keys(r), ["/srv/a|secret|aws"])                # the app that is gone: gone
        self.assertEqual(r["assets"][0]["info"]["アプリ"][0]["secrets"], 1)
        looked = findings.merge_host(prev, host(NOW, apps=[{"dir": "/srv/a", "secrets": 0}],
                                                scan={"roots": ["/srv"], "secrets": True}), TODAY)
        self.assertEqual(keys(looked), [])

    def test_an_image_that_could_not_be_scanned_keeps_its_findings(self):
        prev = host(OLD, [app_item("/srv/a", "vuln|image|nginx", image="nginx:1"),
                          {"id": "web", "kind": "vuln", "level": "high", "key": "vuln|image|nginx", "image": "nginx:1"}],
                    apps=[{"dir": "/srv/a"}])
        new = host(NOW, apps=[{"dir": "/srv/a"}], scan={"roots": ["/srv"], "unscanned_images": ["nginx:1"]})
        self.assertEqual(keys(findings.merge_host(prev, new, TODAY)), ["/srv/a|vuln|image|nginx", "web"])

    def test_a_docker_config_check_that_failed_keeps_its_findings(self):
        prev = host(OLD, [app_item("/srv/a", "config|DS002")], apps=[{"dir": "/srv/a"}])
        new = host(NOW, apps=[{"dir": "/srv/a"}], scan={"roots": ["/srv"], "unscanned_config": ["/srv/a"]})
        self.assertEqual(keys(findings.merge_host(prev, new, TODAY)), ["/srv/a|config|DS002"])

    def test_a_kept_eol_moves_up_as_its_end_comes_closer(self):
        # kept for months without a scan: the half-year line must still alert
        prev = host(OLD, [app_item("/srv/a", "eol|rails|8.1", level="warning", end="2027-03-01", days=300)],
                    [{"product": "rails", "app": "/srv/a", "end": "2027-03-01", "days": 300, "level": "warning"}],
                    [{"dir": "/srv/a"}])
        r = findings.merge_host(prev, host(NOW, scan={"roots": []}), TODAY)
        [f], [i] = r["findings"], r["inventory"]
        self.assertEqual((f["level"], f["days"]), ("high", 106))
        self.assertEqual((i["level"], i["days"]), ("high", 106))
        self.assertEqual(len(findings.new_alerts(prev, r)), 1)

    def test_the_first_scan_has_nothing_to_keep(self):
        new = host(NOW, [app_item("/srv/a", "vuln|npm|x")], apps=[{"dir": "/srv/a"}], scan={"roots": ["/srv"]})
        self.assertEqual(keys(findings.merge_host(None, new, TODAY)), ["/srv/a|vuln|npm|x"])


def aws(collected, findings_=(), inventory=(), assets=(), scan=None):
    res = {"source": "prod", "group": "AWS prod", "collected": collected, "findings": list(findings_),
           "inventory": list(inventory), "assets": list(assets), "trends": []}
    if scan is not None:
        res["scan"] = scan
    return res


class FileOfAFindingTest(unittest.TestCase):
    def test_the_file_keeps_a_colon_in_a_folder_name(self):
        f = findings._file_of
        self.assertEqual(f({"where": "/srv/app/config:old/key.py:3"}), "/srv/app/config:old/key.py")
        self.assertEqual(f({"where": "/srv/a/Gemfile.lock（1.0 → 1.2）"}), "/srv/a/Gemfile.lock")
        self.assertEqual(f({"where": "/srv/a/compose.yml（ruby:3.2）"}), "/srv/a/compose.yml")
        self.assertEqual(f({"where": "/srv/a/.env:0"}), "/srv/a/.env")
        self.assertEqual(f({"where": "コンテナ web（nginx:1）"}), "")

    def test_a_secret_under_an_unread_folder_with_a_colon_is_kept(self):
        prev = host(OLD, [app_item("/srv/app", "secret|x", where="/srv/app/config:old/key.py:3")],
                    apps=[{"dir": "/srv/app", "checked": OLD}])
        new = host(NOW, apps=[{"dir": "/srv/app"}],
                   scan={"roots": ["/srv/app"], "secrets": True, "unread": ["/srv/app/config:old"]})
        self.assertEqual(keys(findings.merge_host(prev, new, TODAY)), ["/srv/app|secret|x"])


    def test_a_folder_only_the_secret_scan_skips_keeps_only_its_secrets(self):
        # a folder named like a [secrets] skip name: Betterleaks did not read it, the lock files and Docker files
        # there were read (a nested app, a compose file): their findings are replaced
        prev = host(OLD, [app_item("/srv/mono", "secret|x", where="/srv/mono/testdata/k.py:3"),
                          app_item("/srv/mono", "config|compose", where="/srv/mono/testdata/compose.yml"),
                          app_item("/srv/mono/testdata/svc", "vuln|bundler|rails")],
                    apps=[{"dir": "/srv/mono", "checked": OLD}, {"dir": "/srv/mono/testdata/svc", "checked": OLD}])
        new = host(NOW, apps=[{"dir": "/srv/mono"}, {"dir": "/srv/mono/testdata/svc"}],
                   scan={"roots": ["/srv"], "secrets": True, "unread_secrets": ["/srv/mono/testdata"]})
        r = findings.merge_host(prev, new, TODAY)
        self.assertEqual(keys(r), ["/srv/mono|secret|x"])
        self.assertEqual(app_dirs(r), ["/srv/mono", "/srv/mono/testdata/svc"])                # each once

    def test_an_app_inside_a_folder_its_outer_app_skips_has_its_own_secrets_replaced(self):
        # svc's own secret scan read its files: a value it no longer finds is gone, whatever mono skipped
        prev = host(OLD, [app_item("/srv/mono/testdata/svc", "secret|y", where="/srv/mono/testdata/svc/k.py:1")],
                    apps=[{"dir": "/srv/mono", "checked": OLD}, {"dir": "/srv/mono/testdata/svc", "checked": OLD}])
        new = host(NOW, apps=[{"dir": "/srv/mono"}, {"dir": "/srv/mono/testdata/svc"}],
                   scan={"roots": ["/srv"], "secrets": True, "unread_secrets": ["/srv/mono/testdata"]})
        self.assertEqual(keys(findings.merge_host(prev, new, TODAY)), [])


class KeptEolBecomesDueTest(unittest.TestCase):
    """A kept app or region was judged at its scan: an end then more than a year away gave no card. When the
    end comes within the year, the merge makes the card the scan would make that day."""

    def eol(self, scanned, **where):
        from kiz_core.findings import build
        from kiz_core.findings.eol import EolDB
        db = EolDB(fetch=lambda p: [{"cycle": "8.1", "eol": "2027-10-10", "latest": "8.1.4"}], cache_dir=None)
        return lambda today: build.eol_finding(db, "rails", "8.1", "app01", "サーバ", "/srv/a/Gemfile.lock",
                                               "/srv/a は Rails 8.1 です", [{"text": "上げます", "cmd": ""}], today,
                                               **where)

    def test_a_kept_app_s_eol_row_makes_its_card_when_the_end_comes_within_the_year(self):
        make = self.eol(dt.date(2026, 6, 1), app="/srv/a")
        card, row = make(dt.date(2026, 6, 1))
        self.assertIsNone(card)                                            # 16 months away: no card then
        prev = host(OLD, inventory=[row], apps=[{"dir": "/srv/a", "checked": OLD}])
        later = dt.date(2027, 1, 1)
        r = findings.merge_host(prev, host(NOW, scan={"roots": ["/srv/b"]}), later)
        [f] = r["findings"]
        want, _ = make(later)
        self.assertEqual({k: f[k] for k in want}, want)                    # the card the scan would make that day
        self.assertEqual(f["checked"], OLD)                                # read then, not now

    def test_a_kept_region_s_eol_row_makes_its_card_too(self):
        make = self.eol(dt.date(2026, 6, 1))
        _, row = make(dt.date(2026, 6, 1))
        row = {**row, "region": "us-east-1"}
        prev = aws(OLD, inventory=[row])
        prev["regions"] = {"us-east-1": OLD}
        r = findings.merge_aws(prev, aws(NOW, scan={"regions": ["ap-northeast-1"]}), dt.date(2027, 1, 1))
        [f] = r["findings"]
        self.assertEqual((f["kind"], f["level"], f["region"]), ("eol", "warning", "us-east-1"))   # 282 days before its end

    def test_a_card_already_kept_is_not_made_twice(self):
        make = self.eol(dt.date(2027, 1, 1), app="/srv/a")
        card, row = make(dt.date(2027, 1, 1))
        prev = host(OLD, [card], [row], apps=[{"dir": "/srv/a", "checked": OLD}])
        r = findings.merge_host(prev, host(NOW, scan={"roots": ["/srv/b"]}), dt.date(2027, 2, 1))
        self.assertEqual(len(r["findings"]), 1)


class KeptRegionEolThroughTheScanTest(unittest.TestCase):
    """The same, through aws_findings: its ids hold the region (a name is unique only within a region)."""

    def scan(self, region, day):
        from kiz_core.findings import build
        from kiz_core.findings.eol import EolDB
        db = EolDB(fetch=lambda p: [{"cycle": "nodejs22.x", "support": "2027-04-30", "eol": "2027-06-30"}]
                   if p == "aws-lambda" else [], cache_dir=None)
        inv = {"regions": [region], "lambda": [{"name": "api", "runtime": "nodejs22.x", "region": region}]}
        r = build.aws_findings(inv, "prod", "AWS prod", db, day)
        r["collected"] = f"{day}T09:00:00+09:00"
        return r

    def eol_ids(self, r):
        return [f["id"] for f in r["findings"] if f["kind"] == "eol"]

    def test_a_kept_region_s_card_is_not_made_twice(self):
        prev = findings.merge_aws(None, self.scan("us-east-1", TODAY), TODAY)
        self.assertEqual(len(self.eol_ids(prev)), 1)
        r = findings.merge_aws(prev, self.scan("ap-northeast-1", TODAY), dt.date(2026, 12, 1))
        self.assertEqual(self.eol_ids(r), self.eol_ids(self.scan("ap-northeast-1", TODAY)) + self.eol_ids(prev))

    def test_a_card_made_from_a_kept_row_has_the_id_the_scan_gives_it(self):
        # the same id: no second alert for it when that region is scanned again
        prev = findings.merge_aws(None, self.scan("us-east-1", dt.date(2026, 1, 1)), dt.date(2026, 1, 1))
        self.assertEqual(self.eol_ids(prev), [])                              # 484 days away then
        r = findings.merge_aws(prev, self.scan("ap-northeast-1", dt.date(2026, 1, 1)), TODAY)
        made = [f["id"] for f in r["findings"] if f["kind"] == "eol" and f["region"] == "us-east-1"]
        self.assertEqual(made, self.eol_ids(self.scan("us-east-1", TODAY)))


class MergeAwsTest(unittest.TestCase):
    def test_regions_not_scanned_are_kept_with_when_they_were_checked(self):
        prev = aws(OLD, [{"id": "t", "region": "ap-northeast-1", "level": "high"},
                         {"id": "u", "region": "us-east-1", "level": "high"}],
                   [{"product": "x", "region": "us-east-1", "end": "2030-01-01", "level": "ok"}],
                   [{"name": "api", "region": "ap-northeast-1"}, {"name": "api", "region": "us-east-1"}])
        prev["regions"] = {"ap-northeast-1": OLD, "us-east-1": OLD}
        new = aws(NOW, [{"id": "t2", "region": "ap-northeast-1", "level": "high"}], [],
                  [{"name": "api", "region": "ap-northeast-1"}], scan={"regions": ["ap-northeast-1"], "cost": True})
        r = findings.merge_aws(prev, new, TODAY)
        self.assertEqual(sorted(f["id"] for f in r["findings"]), ["t2", "u"])
        self.assertEqual(sorted((a["name"], a["region"]) for a in r["assets"]),
                         [("api", "ap-northeast-1"), ("api", "us-east-1")])
        self.assertEqual([i["region"] for i in r["inventory"]], ["us-east-1"])
        self.assertEqual(r["regions"], {"ap-northeast-1": NOW, "us-east-1": OLD})
        self.assertNotIn("scan", r)

    def test_cost_trends_are_kept_when_the_costs_could_not_be_read(self):
        prev = aws(OLD)
        prev["trends"] = [{"metric": "cost"}]
        r = findings.merge_aws(prev, aws(NOW, scan={"regions": ["ap-northeast-1"], "cost": False}), TODAY)
        self.assertEqual(r["trends"], [{"metric": "cost"}])
        r = findings.merge_aws(prev, aws(NOW, scan={"regions": ["ap-northeast-1"], "cost": True}), TODAY)
        self.assertEqual(r["trends"], [])


class AwsScanTest(unittest.TestCase):
    def test_the_result_says_which_regions_and_whether_costs_were_read(self):
        from kiz_core.findings import build
        from kiz_core.findings.eol import EolDB
        no_db = EolDB(fetch=lambda p: [], cache_dir=None)
        r = build.aws_findings({"regions": ["ap-northeast-1", "../x", 3]}, "prod", "AWS prod", no_db, TODAY)
        self.assertEqual(r["scan"], {"regions": ["ap-northeast-1"], "cost": False})
        r = build.aws_findings({"regions": [], "cost": {"daily": []}}, "prod", "AWS prod", no_db, TODAY)
        self.assertTrue(r["scan"]["cost"])


class StoreTest(unittest.TestCase):
    def test_store_merges_with_the_stored_result_under_a_lock_and_notifies_once(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            findings.save(host(OLD, [app_item("/srv/a", "vuln|npm|x")], apps=[{"dir": "/srv/a"}]), d)
            seen = []
            new = host(NOW, [app_item("/srv/b", "vuln|npm|x")], apps=[{"dir": "/srv/b"}], scan={"roots": ["/srv/b"]})
            saved_when_sent = []

            def send():   # the alert goes once the result is saved: stopped while sending, the cards are there
                saved_when_sent.append(keys(findings.previous("app01", d)))
                return {"teams": "ok"}
            path, sent, result = findings.store(new, findings.merge_host,
                                                notify=lambda old, res: seen.append((old, res)) or send,
                                                today=TODAY, directory=d)
            self.assertEqual(sent, {"teams": "ok"})
            self.assertEqual(len(seen), 1)
            self.assertEqual(saved_when_sent, [["/srv/a|vuln|npm|x", "/srv/b|vuln|npm|x"]])
            self.assertEqual(keys(seen[0][0]), ["/srv/a|vuln|npm|x"])          # the one stored before
            self.assertEqual(keys(findings.previous("app01", d)), ["/srv/a|vuln|npm|x", "/srv/b|vuln|npm|x"])
            self.assertEqual([x["source"] for x in findings.load_all(d)], ["app01"])   # the lock is no result
            self.assertTrue((d / "app01.lock").exists())

    def test_forget_removes_under_the_same_lock(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            findings.save(host(OLD, [app_item("/srv/a", "vuln|npm|x")], apps=[{"dir": "/srv/a"}]), d)
            self.assertEqual(findings.forget("app01", findings.remove_folder, "/srv/a", d), ["/srv/a"])
            self.assertEqual(keys(findings.previous("app01", d)), [])
            self.assertEqual(findings.forget("app01", findings.remove_folder, "/srv/a", d), [])
            self.assertIsNone(findings.forget("nobody", findings.remove_folder, "/srv/a", d))


class RemoveTest(unittest.TestCase):
    def test_remove_a_folder_drops_its_apps_only(self):
        prev = host(OLD, [app_item("/srv/a", "vuln|npm|x"), app_item("/srv/b", "vuln|npm|x"),
                          {"id": "os", "kind": "vuln", "level": "high", "key": "k"}],
                    [{"product": "rails", "app": "/srv/a"}],
                    [{"dir": "/srv/a"}, {"dir": "/srv/b"}])
        r, gone = findings.remove_folder(prev, "/srv/a")
        self.assertEqual(gone, ["/srv/a"])
        self.assertEqual(keys(r), ["/srv/b|vuln|npm|x", "os"])
        self.assertEqual(r["inventory"], [])
        self.assertEqual(app_dirs(r), ["/srv/b"])

    def test_remove_the_secret_values_of_a_folder_keeps_everything_else(self):
        # ./kiz remove <target> <folder> --secrets: after fixing them (a target's secrets cannot be checked again yet)
        secret = lambda app, k: {**app_item(app, k), "kind": "secret"}
        prev = host(OLD, [secret("/srv/a", "secret|jwt"), app_item("/srv/a", "vuln|npm|x"), secret("/srv/b", "secret|jwt"),
                          {"id": "os", "kind": "vuln", "level": "high", "key": "k"}],
                    [{"product": "rails", "app": "/srv/a"}],
                    [{"dir": "/srv/a"}, {"dir": "/srv/b"}])
        r, gone = findings.remove_secrets(prev, "/srv/a")
        self.assertEqual(gone, ["/srv/a"])
        self.assertEqual(keys(r), ["/srv/a|vuln|npm|x", "/srv/b|secret|jwt", "os"])
        self.assertEqual(r["inventory"], prev["inventory"])
        self.assertEqual(app_dirs(r), ["/srv/a", "/srv/b"])
        self.assertEqual(findings.remove_secrets(r, "/srv/a")[1], [])
        # the ledger's key icon and count of that app go too (a scan that does not look again keeps them otherwise)
        prev["assets"][0]["info"]["アプリ"] = [{"dir": "/srv/a", "secrets": 1}, {"dir": "/srv/b", "secrets": 1}]
        r, _ = findings.remove_secrets(prev, "/srv/a")
        self.assertEqual([a.get("secrets") for a in r["assets"][0]["info"]["アプリ"]], [None, 1])

    def test_remove_the_secret_values_of_a_folder_takes_its_nested_apps_too(self):
        # the card says "this folder and the apps in it": /srv/a/sub goes with /srv/a, /srv/ab is another folder
        secret = lambda app: {**app_item(app, "secret|jwt"), "kind": "secret"}
        prev = host(OLD, [secret("/srv/a"), secret("/srv/a/sub"), secret("/srv/ab")], [],
                    [{"dir": "/srv/a"}, {"dir": "/srv/a/sub"}, {"dir": "/srv/ab"}])
        r, gone = findings.remove_secrets(prev, "/srv/a")
        self.assertEqual(gone, ["/srv/a", "/srv/a/sub"])
        self.assertEqual(keys(r), ["/srv/ab|secret|jwt"])

    def test_remove_a_region(self):
        prev = aws(OLD, [{"id": "t", "region": "us-east-1"}], [], [{"name": "api", "region": "us-east-1"}])
        prev["regions"] = {"us-east-1": OLD}
        r, gone = findings.remove_region(prev, "us-east-1")
        self.assertEqual((gone, r["findings"], r["assets"], r["regions"]), (["us-east-1"], [], [], {}))



class ForgetCommandTest(unittest.TestCase):
    """kiz core forget (./kiz remove): what it says decides what the user does next."""

    def run_it(self, *args):
        import contextlib
        import io
        import tempfile
        from pathlib import Path
        from kiz_core.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            findings.save(host(OLD, [app_item("/srv/a", "vuln|npm|x")], apps=[{"dir": "/srv/a"}, {"dir": "/srv/b"}]),
                          Path(d))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["forget", *args, "--findings-dir", d])
            return rc, out.getvalue(), err.getvalue(), findings.previous("app01", Path(d))

    def test_a_folder_names_the_apps_removed(self):
        rc, out, _, stored = self.run_it("app01", "--folder", "/srv/a")
        self.assertEqual(rc, 0)
        self.assertIn("/srv/a", out)
        self.assertEqual(app_dirs(stored), ["/srv/b"])

    def test_a_folder_with_no_app_lists_the_stored_ones(self):
        rc, _, err, stored = self.run_it("app01", "--folder", "/srv/c")
        self.assertEqual(rc, 1)
        self.assertIn("/srv/a", err)
        self.assertIn("/srv/b", err)
        self.assertEqual(app_dirs(stored), ["/srv/a", "/srv/b"])

    def test_secret_values_none_under_a_folder_lists_only_the_apps_that_have_some(self):
        # no app under /srv/a has secret values: listing every app would offer folders that fail the same way
        rc, _, err, stored = self.run_it("app01", "--folder", "/srv/a", "--secrets")
        self.assertEqual(rc, 1)
        self.assertIn("no secret values", err)
        self.assertNotIn("/srv/b", err)
        self.assertEqual(app_dirs(stored), ["/srv/a", "/srv/b"])

    def test_a_relative_folder_is_refused(self):
        rc, _, err, stored = self.run_it("app01", "--folder", "srv/a")
        self.assertEqual(rc, 2)
        self.assertEqual(app_dirs(stored), ["/srv/a", "/srv/b"])

    def test_an_unknown_target_says_so(self):
        rc, _, err, _ = self.run_it("nobody", "--folder", "/srv/a")
        self.assertEqual(rc, 1)
        self.assertIn("nobody", err)



class ReachInStepWithTheScanTest(unittest.TestCase):
    def test_the_depth_and_the_folders_not_looked_into_are_scan_host_s(self):
        import re
        from pathlib import Path
        script = (Path(__file__).resolve().parents[2] / "scripts" / "scan-host.sh").read_text()
        find = script[script.index('  find_cmd="LC_ALL=C find'):script.index("-printf 'A%h")]
        self.assertIn(f"-maxdepth {findings.APP_DEPTH + 1} ", find)
        pruned = find[find.index("-name node_modules"):find.index(r"\) -prune -o -type f")]
        self.assertEqual(set(re.findall(r"-name (\S+)", pruned)), findings.NOT_LOOKED_INTO)



class ReviewFindingsTest(unittest.TestCase):
    """The fresh review after the first version (2026-11-15)."""

    def test_a_folder_the_scan_does_not_look_into_reaches_only_itself(self):
        # find prunes a starting point named build too: a scan of /srv/build reads nothing below it
        prev = host(OLD, [app_item("/srv/build/x", "vuln|npm|x")], apps=[{"dir": "/srv/build/x"}])
        r = findings.merge_host(prev, host(NOW, apps=[{"dir": "/srv/build"}], scan={"roots": ["/srv/build"]}), TODAY)
        self.assertIn("/srv/build/x", app_dirs(r))

    def test_items_in_a_folder_of_an_app_nobody_could_read_are_kept(self):
        # the app was read, its conf/ folder was not: what was found there before stays
        prev = host(OLD, [app_item("/srv/a", "secret|aws", where="/srv/a/conf/k.yml:3"),
                          app_item("/srv/a", "config|DS002", where="/srv/a/data/Dockerfile:1"),
                          app_item("/srv/a", "vuln|image|nginx", where="/srv/a/data/Dockerfile（nginx:1）"),
                          app_item("/srv/a", "secret|gh", where="/srv/a/main.rb:1")],
                    apps=[{"dir": "/srv/a"}])
        new = host(NOW, apps=[{"dir": "/srv/a"}],
                   scan={"roots": ["/srv"], "unread": ["/srv/a/conf", "/srv/a/data"], "secrets": True})
        self.assertEqual(keys(findings.merge_host(prev, new, TODAY)),
                         ["/srv/a|config|DS002", "/srv/a|secret|aws", "/srv/a|vuln|image|nginx"])

    def test_one_id_is_one_item_and_the_new_reading_wins(self):
        prev = host(OLD, [app_item("/srv/a", "vuln|image|nginx", id="same", level="high")], apps=[{"dir": "/srv/a"}])
        new = host(NOW, [app_item("/srv/a/sub", "vuln|image|nginx", id="same", level="critical")],
                   apps=[{"dir": "/srv/a/sub"}], scan={"roots": ["/srv/a/sub"]})
        r = findings.merge_host(prev, new, TODAY)
        self.assertEqual([(f["id"], f["level"]) for f in r["findings"]], [("same", "critical")])

    def test_kept_regions_and_host_items_say_when_they_were_read(self):
        prev = aws(OLD, [{"id": "u", "region": "us-east-1", "level": "high"}])
        prev["regions"] = {"us-east-1": OLD}
        new = aws(NOW, [{"id": "t", "region": "ap-northeast-1", "level": "high"}],
                  scan={"regions": ["ap-northeast-1"], "cost": True})
        r = findings.merge_aws(prev, new, TODAY)
        self.assertEqual({f["id"]: f.get("checked") for f in r["findings"]}, {"t": NOW, "u": OLD})
        prev = host(OLD, [{"id": "web", "kind": "vuln", "level": "high", "key": "k", "image": "nginx:1"}])
        r = findings.merge_host(prev, host(NOW, scan={"roots": [], "unscanned_images": ["nginx:1"]}), TODAY)
        self.assertEqual(r["findings"][0]["checked"], OLD)


class UnreadableStoredResultTest(unittest.TestCase):
    """A stored result that cannot be read is not "no result": saving over it would drop every app not read."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        (self.d / "app01.json").write_text("{broken")

    def test_a_scan_is_not_stored_over_it(self):
        new = host(NOW, [app_item("/srv/b", "vuln|npm|x")], apps=[{"dir": "/srv/b"}], scan={"roots": ["/srv/b"]})
        with self.assertRaises(findings.StoredResultUnreadable):
            findings.store(new, findings.merge_host, today=TODAY, directory=self.d)
        self.assertEqual((self.d / "app01.json").read_text(), "{broken")

    def test_removing_everything_puts_it_aside_so_the_next_scan_starts_over(self):
        self.assertEqual(findings.forget("app01", findings.remove_folder, "/", self.d), ["(unreadable)"])
        self.assertFalse((self.d / "app01.json").exists())
        self.assertEqual(len(list(self.d.glob("app01.json.broken-*"))), 1)
        (self.d / "prod.json").write_text("[")
        self.assertEqual(findings.forget("prod", findings.remove_region, "all", self.d), ["(unreadable)"])

    def test_removing_only_the_secret_values_of_everything_keeps_it_and_says_how_to_start_over(self):
        # ./kiz remove app01 / --secrets asks for the secret values only: putting the whole result aside would
        # drop every other result of app01 while saying the secret values were removed (CodeRabbit, #11)
        import contextlib
        import io
        from kiz_core.__main__ import main
        with self.assertRaises(findings.StoredResultUnreadable):
            findings.forget("app01", findings.remove_secrets, "/", self.d)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = main(["forget", "app01", "--folder", "/", "--secrets", "--findings-dir", str(self.d)])
        self.assertEqual(rc, 1)
        self.assertEqual((self.d / "app01.json").read_text(), "{broken")
        self.assertEqual(list(self.d.glob("app01.json.broken-*")), [])
        self.assertIn("could not be read", err.getvalue())
        self.assertIn("so nothing was removed", err.getvalue())
        self.assertIn("./kiz remove app01 /\n", err.getvalue() + "\n")

    def test_removing_one_folder_of_it_is_refused(self):
        with self.assertRaises(findings.StoredResultUnreadable):
            findings.forget("app01", findings.remove_folder, "/srv/a", self.d)
        self.assertEqual((self.d / "app01.json").read_text(), "{broken")


class LockTest(unittest.TestCase):
    def test_a_second_store_waits_for_the_first(self):
        import tempfile
        import threading
        import time
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            done = []
            with findings._locked("app01", d):
                t = threading.Thread(target=lambda: done.append(
                    findings.store(host(NOW, scan={"roots": []}), findings.merge_host, today=TODAY, directory=d)))
                t.start()
                time.sleep(0.3)
                self.assertEqual(done, [])                                   # still waiting
            t.join(5)
            self.assertEqual(len(done), 1)


class RemoveAllTest(unittest.TestCase):
    def test_all_regions(self):
        prev = aws(OLD, [{"id": "t", "region": "us-east-1"}], [], [{"name": "api", "region": "eu-west-1"}])
        r, gone = findings.remove_region(prev, "all")
        self.assertEqual((r["findings"], r["assets"], sorted(gone)), ([], [], ["eu-west-1", "us-east-1"]))



class UnreadableStoredResultCommandTest(unittest.TestCase):
    def run_main(self, argv, stdin=""):
        import contextlib
        import io
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock
        from kiz_core.__main__ import main
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "kiz_server.json").write_text("{broken")
            (Path(d) / "prod.json").write_text("{broken")
            err = io.StringIO()
            with mock.patch.object(findings, "FINDINGS_DIR", Path(d)), mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                    contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = main([*argv, "--findings-dir", d] if argv[0] == "forget" else argv)
            return rc, err.getvalue()

    def test_forget_of_one_folder_names_the_command_that_starts_over(self):
        rc, err = self.run_main(["forget", "kiz server", "--folder", "/srv/a"])
        self.assertEqual(rc, 1)
        self.assertIn("could not be read", err)
        self.assertIn("./kiz remove kiz-server /", err)

    def test_an_aws_scan_is_not_stored_and_names_the_command(self):
        import json
        rc, err = self.run_main(["ingest-aws", "--source", "prod"], json.dumps({"regions": ["us-east-1"]}))
        self.assertEqual(rc, 1)
        self.assertIn("nothing was stored", err)
        self.assertIn("./kiz remove --aws prod all", err)


if __name__ == "__main__":
    unittest.main()

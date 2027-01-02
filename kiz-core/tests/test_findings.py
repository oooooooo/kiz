import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from kiz_core.dashboard import collect
from kiz_core.findings import build, load_all, save
from kiz_core.findings.eol import EolDB, level_for

TODAY = dt.date(2026, 11, 6)
EOL = {
    "ubuntu": [{"cycle": "26.04", "eol": "2031-05-29"}, {"cycle": "22.04", "eol": "2027-06-01", "extendedSupport": "2032-04-21"}],
    "rails": [{"cycle": "8.1", "eol": "2027-10-10"}],
    "ruby": [{"cycle": "4.0", "eol": "2029-03-31"}],
    "aws-lambda": [{"cycle": "python3.13", "support": "2029-06-30", "eol": "2029-08-31"},
                   {"cycle": "python3.9", "support": "2025-12-15", "eol": "2027-08-31", "releaseLabel": "Python 3.9"},
                   {"cycle": "nodejs22.x", "support": "2027-04-30", "eol": "2027-06-30"}],
    "amazon-rds-mysql": [{"cycle": "8.4", "eol": "2029-07-31"}],
    "amazon-linux": [{"cycle": "2023", "eol": "2029-06-30"}],
}


def db():
    return EolDB(fetch=lambda p: EOL.get(p, []), cache_dir=None)


def trivy(ptype, target, vulns):
    return {"Results": [{"Target": target, "Type": ptype, "Vulnerabilities": vulns}]}


def v(pkg, inst, fixed, sev, vid):
    return {"PkgName": pkg, "InstalledVersion": inst, "FixedVersion": fixed, "Severity": sev, "VulnerabilityID": vid}


class EolTest(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(level_for("2026-01-01", TODAY)[0], "critical")
        self.assertEqual(level_for("2027-03-01", TODAY)[0], "high")       # < 6 months
        self.assertEqual(level_for("2027-06-01", TODAY), ("warning", 207))
        self.assertEqual(level_for("2029-01-01", TODAY)[0], None)

    def test_lambda_uses_deprecation_date_and_newest_same_family(self):
        info = db().lookup("aws-lambda", "python3.9")
        self.assertEqual((info["end"], info["newest"]), ("2025-12-15", "python3.13"))


class VulnTest(unittest.TestCase):
    def test_two_versions_of_one_package_in_one_place_are_one_card_at_the_worse_level(self):
        # one id per package and place: two would lose one in the merge (one item per id), and a version in the
        # id would alert again on every upgrade that is not yet the fixed one
        rep = trivy("npm", "package-lock.json", [v("minimist", "0.0.8", "0.2.4", "HIGH", "GHSA-1"),
                                                 v("minimist", "1.2.0", "1.2.6", "CRITICAL", "GHSA-2")])
        for app in ("myapp", None):
            [f] = build.vuln_findings(rep, "app01", "サーバ", "/app" if app else "", app)
            self.assertEqual(f["level"], "critical")
            self.assertIn("0.0.8, 1.2.0 → 1.2.6", f["where"])
        up = trivy("npm", "package-lock.json", [v("minimist", "1.2.1", "1.2.6", "CRITICAL", "GHSA-2")])
        self.assertEqual(build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")[0]["id"],
                         build.vuln_findings(up, "app01", "サーバ", "/app", "myapp")[0]["id"])   # upgraded, not fixed

    def test_each_package_manager_gets_its_own_documented_command(self):
        # yarn and pnpm apps got "npm install", and pipenv and poetry apps "pip install": neither touches their lock file
        for ptype, cmd in (("npm", "npm install qs@6.7.3"), ("pnpm", "pnpm update qs@6.7.3"),
                           ("pipenv", "pipenv upgrade 'qs>=6.7.3'"), ("poetry", "poetry add 'qs>=6.7.3'"),
                           ("gomod", "go get qs@v6.7.3 && go mod tidy"), ("composer", "composer update qs")):
            with self.subTest(ptype=ptype):
                [f] = build.vuln_findings(trivy(ptype, "lock", [v("qs", "6.7.0", "6.7.3", "HIGH", "CVE-1")]),
                                          "app01", "サーバ", "/app", "myapp")
                self.assertEqual(f["steps"][0]["cmd"], f"cd /app && {cmd}")
                self.assertTrue(f["steps"][0]["source"]["url"].startswith("https://"))

    def test_a_node_package_another_one_brings_in_gets_the_override(self):
        # npm install <indirect> added a second copy and left the vulnerable one; pnpm update changed nothing, exit 0
        for ptype, word in (("npm", "overrides"), ("pnpm", "overrides"), ("yarn", "resolutions")):
            with self.subTest(ptype=ptype):
                [f] = build.vuln_findings(trivy(ptype, "lock", [v("qs", "6.7.0", "6.7.3", "HIGH", "CVE-1")]),
                                          "app01", "サーバ", "/app", "myapp")
                [s] = [s for s in f["steps"] if word in s["text"]]
                self.assertTrue(s["source"]["url"].startswith("https://"))

    def test_an_old_copy_inside_another_package_is_told_of_after_the_direct_one_is_raised(self):
        # seen in node:24 (2027-01-01): npm install qs@6.7.3 left express's own qs 6.7.0; an override with a version
        # then stopped with EOVERRIDE, and "$qs" worked
        for ptype, word, look in (("npm", "overrides", "npm ls qs"), ("pnpm", "overrides", "pnpm why qs"),
                                  ("yarn", "resolutions", "yarn why qs")):
            with self.subTest(ptype=ptype):
                [f] = build.vuln_findings(trivy(ptype, "lock", [v("qs", "6.5.2", "6.7.3", "HIGH", "CVE-1"),
                                                               v("qs", "6.7.0", "6.7.3", "HIGH", "CVE-1")]),
                                          "app01", "サーバ", "/app", "myapp")
                [s] = [s for s in f["steps"] if word in s["text"]]
                for text in (s["text"], s["textMany"]):
                    self.assertIn(look, text)
                    self.assertEqual('"$qs"' in text, ptype == "npm")

    def test_each_app_of_a_row_is_tested_in_its_own_folder(self):
        # two apps' updates, then one "npm test": only the last folder's app was tested
        fs = [build.vuln_findings(trivy("npm", "lock", [v("qs", "1.0", "6.7.3", "HIGH", "CVE-1")]), "web", "サーバ",
                                  f"/{app}", app)[0] for app in ("a", "b b")]
        steps = collect._merge_steps([f["steps"] for f in fs])
        self.assertEqual(steps[-1]["cmd"], "cd /a && npm test\ncd '/b b' && npm test")

    def test_a_yarn_app_gets_the_command_of_each_yarn(self):
        # Trivy says "yarn" for both lock files, and Yarn 1 has no "up"
        [f] = build.vuln_findings(trivy("yarn", "yarn.lock", [v("qs", "6.7.0", "6.7.3", "HIGH", "CVE-1")]),
                                  "app01", "サーバ", "/app", "myapp")
        by_cmd = {s["cmd"]: s["text"] for s in f["steps"]}
        self.assertIn("Yarn 2 以降", by_cmd["cd /app && yarn up qs@6.7.3"])
        self.assertIn("Yarn 1", by_cmd["cd /app && yarn upgrade qs@6.7.3"])

    def test_two_apps_with_different_fixed_versions_share_no_wrong_version(self):
        # the merged row showed the first app's version for both
        for ptype in ("pip", "npm", "pnpm", "yarn", "poetry"):
            with self.subTest(ptype=ptype):
                fs = [build.vuln_findings(trivy(ptype, "lock", [v("qs", "1.0", fixed, "HIGH", "CVE-1")]), "web", "サーバ",
                                          f"/{app}", app)[0] for app, fixed in (("a", "6.7.3"), ("b", "6.10.3"))]
                steps = collect._merge_steps([f["steps"] for f in fs])
                self.assertEqual(len(steps), len(fs[0]["steps"]))
                for s in steps:
                    self.assertNotIn("6.7.3", s["text"])
                    self.assertNotIn("textMany", s)
                self.assertTrue(any("「対象」" in s["text"] for s in steps))

    def test_an_os_package_is_updated_as_its_release_does(self):
        for ptype, name, cmd in (("centos", "7.9.2009", "sudo yum update curl"), ("centos", "7 (Core)", "sudo yum update curl"),
                                 ("redhat", "9.4", "sudo dnf upgrade curl")):
            with self.subTest(ptype=ptype):
                rep = {"Metadata": {"OS": {"Family": ptype, "Name": name}},
                       **trivy(ptype, "web", [v("curl", "8.0", "8.5", "HIGH", "CVE-1")])}
                [f] = build.vuln_findings(rep, "web", "サーバ", "", None)
                self.assertEqual(f["steps"][0]["cmd"], cmd)
                self.assertNotIn("needrestart", " ".join(s["cmd"] for s in f["steps"]))   # not packaged there

    def test_a_kernel_package_is_followed_by_a_restart_of_the_server(self):
        for ptype, name in (("amazon", "2023.12"), ("amazon", "2 (Karoo)"), ("redhat", "9.4"), ("centos", "7.9.2009")):
            with self.subTest(ptype=ptype, name=name):
                rep = {"Metadata": {"OS": {"Name": name}}, **trivy(ptype, "web", [v("kernel", "6.1", "6.2", "HIGH", "CVE-1")])}
                [f] = build.vuln_findings(rep, "web", "サーバ", "", None)
                self.assertEqual(f["steps"][-1]["cmd"], "sudo reboot")

    def test_an_os_whose_release_kiz_cannot_tell_gets_no_command(self):
        for ptype, name in (("amazon", ""), ("amazon", "2026.1"), ("redhat", ""), ("redhat", "unknown")):
            with self.subTest(ptype=ptype, name=name):
                rep = {"Metadata": {"OS": {"Name": name}}, **trivy(ptype, "web", [v("curl", "8.0", "8.5", "HIGH", "CVE-1")])}
                [f] = build.vuln_findings(rep, "web", "サーバ", "", None)
                self.assertEqual([s["cmd"] for s in f["steps"]], ["", ""])

    def test_amazon_linux_2_and_2023_keep_their_own_commands_when_merged(self):
        fs = [build.vuln_findings({"Metadata": {"OS": {"Name": name}}, **trivy("amazon", "web", [
            v("curl", "8.0", "8.5", "HIGH", "CVE-1")])}, name, "サーバ", "", None)[0] for name in ("2 (Karoo)", "2023.12")]
        steps = {s["cmd"]: s["text"] for s in collect._merge_steps([f["steps"] for f in fs])}
        self.assertIn("Amazon Linux 2 ", steps["sudo yum update curl"])
        self.assertIn("Amazon Linux 2023", steps["sudo dnf upgrade --releasever=latest curl"])

    def test_requirements_txt_is_edited_not_only_installed_over(self):
        # pip install changes the environment and leaves requirements.txt (what the scan reads) as it was
        [f] = build.vuln_findings(trivy("pip", "requirements.txt", [v("urllib3", "2.0.6", "2.0.7", "HIGH", "CVE-1")]),
                                  "app01", "サーバ", "/app", "myapp")
        # "==": Trivy reads no version from ">=", so the package would leave the scan and the card would go unchecked
        self.assertIn("urllib3==2.0.7", f["steps"][0]["text"])
        self.assertEqual(f["steps"][0]["cmd"], "cd /app && pip install -r requirements.txt")
        [f] = build.vuln_findings(trivy("pip", "sub dir/requirements-dev.txt", [v("urllib3", "2.0.6", "2.0.7", "HIGH", "C")]),
                                  "app01", "サーバ", "/app", "myapp")
        self.assertIn("sub dir/requirements-dev.txt", f["steps"][0]["text"])
        self.assertEqual(f["steps"][0]["cmd"], "cd /app && pip install -r 'sub dir/requirements-dev.txt'")

    def test_amazon_linux_2023_is_updated_from_its_newest_release(self):
        # AL2023 stays on the release it was made from: "yum update" said "Nothing to do"
        for name, cmd in (("2023.12.20261117 (Amazon Linux)", "sudo dnf upgrade --releasever=latest curl"),
                          ("2 (Karoo)", "sudo yum update curl")):
            with self.subTest(name=name):
                rep = {"Metadata": {"OS": {"Family": "amazon", "Name": name}},
                       **trivy("amazon", "web", [v("curl", "8.0", "8.5", "HIGH", "CVE-1")])}
                [f] = build.vuln_findings(rep, "web", "サーバ", "", None)
                self.assertEqual(f["steps"][0]["cmd"], cmd)

    def test_a_package_in_two_lock_files_of_one_app_is_a_card_per_file(self):
        # each card names its own file and version: one card would show the second file's version as the first's
        rep = {"Results": [{"Target": "requirements.txt", "Type": "pip",
                            "Vulnerabilities": [v("django", "3.2.1", "3.2.25", "HIGH", "GHSA-1")]},
                           {"Target": "requirements-dev.txt", "Type": "pip",
                            "Vulnerabilities": [v("django", "4.0.0", "4.2.16", "CRITICAL", "GHSA-2")]}]}
        fs = sorted(build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp"), key=lambda f: f["where"])
        self.assertEqual([f["where"] for f in fs], ["/app/requirements-dev.txt（4.0.0 → 4.2.16）",
                                                    "/app/requirements.txt（3.2.1 → 3.2.25）"])
        self.assertEqual(len({f["id"] for f in fs}), 2)

    def test_the_search_versions_are_the_ones_each_package_has(self):
        # actionpack 8.1.1 and railties 8.0.1 on one Rails card: no actionpack 8.0.1 to search for
        rep = trivy("bundler", "Gemfile.lock", [v("actionpack", "8.1.1", ">= 8.1.4.1", "HIGH", "GHSA-1"),
                                                v("railties", "8.0.1", ">= 8.1.4.1", "HIGH", "GHSA-2")])
        [f] = build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")
        self.assertIn(["actionpack", "8.1.1"], f["sw"])
        self.assertIn(["railties", "8.0.1"], f["sw"])
        self.assertNotIn(["actionpack", "8.0.1"], f["sw"])
        self.assertNotIn(["railties", "8.1.1"], f["sw"])
        self.assertIn(["rails", "8.0.1"], f["sw"])                      # rails<8.1 still finds the card

    def test_rails_gems_merge_and_pick_fix_on_same_line(self):
        rep = trivy("bundler", "Gemfile.lock", [
            v("activestorage", "8.1.3.1", "~> 8.0.5, >= 8.0.5.2, >= 8.1.4.1", "CRITICAL", "GHSA-1"),
            v("actionpack", "8.1.3.1", ">= 8.1.4.1", "HIGH", "GHSA-2"),
            v("rack", "3.2.7", "~> 2.2.25, ~> 3.1.23, >= 3.2.8", "HIGH", "GHSA-3"),
            v("loofah", "2.25.2", ">= 2.25.3", "MEDIUM", "GHSA-4"),       # medium: not actionable here
        ])
        fs = {f["key"]: f for f in build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")}
        self.assertEqual(set(fs), {"vuln|bundler|rails", "vuln|bundler|rack"})
        rails = fs["vuln|bundler|rails"]
        self.assertEqual(rails["level"], "critical")
        self.assertEqual(rails["steps"][0]["cmd"], "cd /app && bundle update rails --conservative")
        self.assertIn("8.1.4.1", rails["next"])
        self.assertEqual(fs["vuln|bundler|rack"]["steps"][0]["cmd"], "cd /app && bundle update rack --conservative")

    def test_cvss_is_the_highest_score_of_the_finding(self):
        def cv(vid, sev, cvss, source=None):
            x = {**v("activestorage", "8.1.3.1", ">= 8.1.4.1", sev, vid), "CVSS": cvss}
            return {**x, "SeveritySource": source} if source else x
        rep = trivy("bundler", "Gemfile.lock", [
            cv("GHSA-1", "HIGH", {"nvd": {"V3Score": 9.8}, "ghsa": {"V3Score": 8.1}}, "ghsa"),  # Trivy's source first
            cv("GHSA-2", "HIGH", {"nvd": {"V40Score": 8.7, "V3Score": 7.5}}),                  # CVSS 3 before 4
            v("rack", "3.2.7", ">= 3.2.8", "HIGH", "GHSA-3"),                                  # no CVSS
        ])
        fs = {f["key"]: f for f in build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")}
        self.assertEqual(fs["vuln|bundler|rails"]["cvss"], 8.1)
        self.assertIsNone(fs["vuln|bundler|rack"]["cvss"])

    def test_each_vulnerability_line_shows_its_cvss_highest_first(self):
        # cvss>=9 narrows the cards: the lines say which vulnerability scores that (2026-11-14)
        def cv(vid, sev, score):
            return {**v("activestorage", "8.1.3.1", ">= 8.1.4.1", sev, vid), "CVSS": {"nvd": {"V3Score": score}}}
        rep = trivy("bundler", "Gemfile.lock", [cv("GHSA-1", "CRITICAL", 7.5), cv("GHSA-2", "CRITICAL", 9.8),
                                                v("activestorage", "8.1.3.1", ">= 8.1.4.1", "HIGH", "GHSA-3")])
        [f] = build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")
        lines = [l for l in f["evidence"] if "GHSA" in l]
        self.assertIn("CVSS 9.8", lines[0])                 # the highest first
        self.assertIn("GHSA-2", lines[0])
        self.assertIn("CVSS 7.5", lines[1])
        self.assertIn("CVSS   -", lines[2])                 # no score: said, not left out

    def test_the_highest_cvss_of_any_package_of_the_card_is_shown(self):
        # a Rails card holds several gems: 9 actionpack lines must not push activestorage's 9.8 out (review 2026-11-14)
        def cv(pkg, vid, sev, score):
            return {**v(pkg, "8.1.3.1", ">= 8.1.4.1", sev, vid), "CVSS": {"nvd": {"V3Score": score}}}
        rep = trivy("bundler", "Gemfile.lock", [cv("actionpack", f"GHSA-a{i}", "HIGH", 7.0) for i in range(9)]
                    + [cv("activestorage", "GHSA-s", "CRITICAL", 9.8)])
        [f] = build.vuln_findings(rep, "app01", "サーバ", "/app", "myapp")
        self.assertIn("activestorage", f["evidence"][0])
        self.assertIn("CVSS 9.8", f["evidence"][0])

    def test_kernel_packages_are_not_listed_individually(self):
        rep = trivy("ubuntu", "app01 (ubuntu 22.04)", [v("linux-headers-5.15.0-171", "5.15.0-171.181", "5.15.0-185.195", "CRITICAL", "CVE-1"),
                                                             v("openssl", "3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.20", "HIGH", "CVE-2")])
        keys = [f["key"] for f in build.vuln_findings(rep, "h", "g", "", None)]
        self.assertEqual(keys, ["vuln|ubuntu|openssl"])


class HostBundleTest(unittest.TestCase):
    def test_host_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "apps/myapp").mkdir(parents=True)
            (b / "os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
            (b / "apps/myapp/.ruby-version").write_text("4.0\n")
            (b / "apps/myapp/Gemfile.lock").write_text("GEM\n  specs:\n    rails (8.1.3.1)\n")
            (b / "trivy/app-myapp.json").write_text(json.dumps(trivy("bundler", "Gemfile.lock",
                                                                      [v("activestorage", "8.1.3.1", ">= 8.1.4.1", "CRITICAL", "GHSA-1")])))
            (b / "meta.json").write_text(json.dumps({"source": "app01", "group": "サーバ", "kernel": "5.15.0-171-generic",
                                                     "kernels_installed": ["5.15.0-171", "5.15.0-202"], "uptime_days": 247,
                                                     "reboot_required": True, "apps": {"myapp": "/srv/myapp"}}))
            r = build.host_findings(b, db(), TODAY)
        kinds = sorted((f["kind"], f["level"]) for f in r["findings"])
        self.assertEqual(kinds, [("eol", "warning"), ("eol", "warning"), ("reboot", "high"), ("vuln", "critical")])
        where = {f["kind"]: f["where"] for f in r["findings"]}
        self.assertEqual(where["vuln"], "/srv/myapp/Gemfile.lock（8.1.3.1 → 8.1.4.1）")
        self.assertEqual({i["product"]: i["level"] for i in r["inventory"]}, {"ubuntu": "warning", "ruby": "ok", "rails": "warning"})

    def test_the_os_packages_are_kept_for_search_with_or_without_a_vulnerability(self):
        # "which servers have nginx?" when a new CVE comes out (2026-11-19): every package Trivy listed
        os_json = {"Results": [{"Target": "app01 (ubuntu 24.04)", "Class": "os-pkgs", "Type": "ubuntu",
                                "Packages": [{"Name": "nginx", "Version": "1.24.0", "Release": "2ubuntu7.5", "SrcName": "nginx"},
                                             {"Name": "openssh-server", "Version": "9.6p1", "Epoch": 1, "SrcName": "openssh",
                                              "SrcVersion": "9.6p1"},
                                             {"Name": "libc6", "Version": "2.39", "SrcName": "glibc", "SrcVersion": "2.39"},
                                             {"Name": "NodeJS", "Version": "18.19.1"}],
                                "Vulnerabilities": []}]}
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "meta.json").write_text(json.dumps({"source": "app01"}))
            (b / "trivy/os.json").write_text(json.dumps(os_json))
            r = build.host_findings(b, db(), TODAY)
            self.assertEqual(r["findings"], [])
            # by the binary package's name and by its source package's (openssh, glibc), upstream version only
            self.assertEqual(r["assets"][0]["packages"], [["glibc", "2.39"], ["libc6", "2.39"], ["nginx", "1.24.0"],
                                                          ["nodejs", "18.19.1"], ["openssh", "9.6p1"],
                                                          ["openssh-server", "9.6p1"]])
            self.assertNotIn("パッケージ", r["assets"][0]["info"])
            # no package database read (the scan sends /etc even then, so Trivy finds the OS and no package):
            # not known, so no list at all (the last one is kept: findings.merge_host), never an empty one
            os_json["Results"][0]["Packages"] = []
            (b / "trivy/os.json").write_text(json.dumps(os_json))
            self.assertNotIn("packages", build.host_findings(b, db(), TODAY)["assets"][0])
            (b / "trivy/os.json").write_text(json.dumps({"Results": []}))
            self.assertNotIn("packages", build.host_findings(b, db(), TODAY)["assets"][0])
            (b / "trivy/os.json").unlink()
            self.assertNotIn("packages", build.host_findings(b, db(), TODAY)["assets"][0])

    def test_an_os_vulnerability_card_names_the_source_package_too(self):
        # glibc<2.40 finds the server by its packages (libc6's source is glibc): its libc6 card must stay too
        os_json = {"Results": [{"Target": "app01 (ubuntu 24.04)", "Class": "os-pkgs", "Type": "ubuntu",
                                "Packages": [{"Name": "libc6", "Version": "2.39", "SrcName": "glibc", "SrcVersion": "2.39"},
                                             {"Name": "libc-bin", "Version": "2.39", "SrcName": "<odd>", "SrcVersion": "2.39"}],
                                "Vulnerabilities": [
                                    {"VulnerabilityID": "CVE-1", "PkgName": "libc6", "InstalledVersion": "2.39-0ubuntu8.3",
                                     "FixedVersion": "2.39-0ubuntu8.4", "Severity": "HIGH"},
                                    {"VulnerabilityID": "CVE-1", "PkgName": "libc-bin", "InstalledVersion": "2.39-0ubuntu8.3",
                                     "FixedVersion": "2.39-0ubuntu8.4", "Severity": "HIGH"}]}]}
        cards = {f["key"]: f for f in build.vuln_findings(os_json, "app01", "g", "", None)}
        self.assertIn(["glibc", "2.39"], cards["vuln|ubuntu|libc6"]["sw"])
        self.assertIn(["libc6", "2.39-0ubuntu8.3"], cards["vuln|ubuntu|libc6"]["sw"])
        self.assertEqual([x[0] for x in cards["vuln|ubuntu|libc-bin"]["sw"]], ["libc-bin"])   # an odd name is dropped

    def test_os_packages_from_the_target_are_checked_and_capped(self):
        # the target may be taken over: odd names are dropped, and past the cap the server says what is left out
        pkgs = [{"Name": "<script>", "Version": "1"}, {"Name": "a" * 200, "Version": "1"}, {"Name": "ok", "Version": "1" * 100},
                {"Name": "ok2", "Version": 3}, {"Name": ["x"], "Version": "1"}, "not a package", {"Name": "zz", "Version": ""}]
        pkgs += [{"Name": f"p{i}", "Version": "1.0"} for i in range(build.PACKAGES_MAX + 5)]
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "meta.json").write_text(json.dumps({"source": "app01"}))
            (b / "trivy/os.json").write_text(json.dumps({"Results": [{"Class": "os-pkgs", "Packages": pkgs},
                                                                      {"Class": "lang-pkgs", "Packages": [{"Name": "rack", "Version": "2"}]}]}))
            a = build.host_findings(b, db(), TODAY)["assets"][0]
        self.assertEqual(len(a["packages"]), build.PACKAGES_MAX)
        names = {n for n, _ in a["packages"]}
        self.assertTrue(names <= {f"p{i}" for i in range(build.PACKAGES_MAX + 5)} | {"zz"}, names - {f"p{i}" for i in range(99999)})
        self.assertNotIn("rack", names)                               # an app's package, not the OS's
        # which ones a search cannot find: those after the last kept name
        self.assertIn(f"「{a['packages'][-1][0]}」より後ろ", a["info"]["パッケージ"])

    def test_a_kept_package_list_still_says_it_was_cut_short(self):
        # ./kiz scan stores each scan over the last (findings.store, as cmd_ingest_host): a list cut at
        # PACKAGES_MAX and kept by scans that read no package must still say which packages a search misses
        from kiz_core import findings
        from kiz_core.dashboard import collect
        from tests.test_dashboard import FakeAPI

        def scan(d, packages, collected):
            b = Path(d) / "bundle"
            (b / "trivy").mkdir(parents=True, exist_ok=True)
            (b / "meta.json").write_text(json.dumps({"source": "app01", "collected": collected}))
            # None: no package database, so Trivy has no OS result at all (what a real scan then gives)
            results = [] if packages is None else [{"Class": "os-pkgs", "Type": "ubuntu", "Packages": packages}]
            (b / "trivy/os.json").write_text(json.dumps({"Results": results}))
            res = build.host_findings(b, db(), TODAY)
            findings.store(res, lambda old, new, today: build.with_history(findings.merge_host(old, new, today), old),
                           directory=Path(d) / "store")
            stored = load_all(Path(d) / "store")
            info = stored[0]["assets"][0]["info"]["パッケージ"] if "パッケージ" in stored[0]["assets"][0]["info"] else None
            cell = {h["name"]: h for r in collect.state(FakeAPI([], [], []), sources=stored)["map"] for h in r["hosts"]}["app01"]
            self.assertEqual(cell["info"].get("パッケージ"), info)   # the 台帳 says what is stored
            # what a search reads: the list kept, every package of it
            self.assertEqual(collect.packages(sources=stored)["hosts"].get("app01"),
                             sorted(stored[0]["assets"][0].get("packages") or []) or None)
            return stored[0]["assets"][0], info

        many = [{"Name": f"p{i:05d}", "Version": "1.0"} for i in range(build.PACKAGES_MAX + 5)]
        with tempfile.TemporaryDirectory() as d:
            a, info = scan(d, many, "2026-10-01T09:00:00+09:00")
            cut = a["packages"][-1][0]
            self.assertIn(f"「{cut}」より後ろ", info)
            # no package database read: the cut list is kept, saying since when and that it was cut
            a, info = scan(d, [], "2026-11-01T09:00:00+09:00")
            self.assertEqual(len(a["packages"]), build.PACKAGES_MAX)
            self.assertIn("2026-10-01", info)
            self.assertIn(f"「{cut}」より後ろ", info)
            # and again by the next such scan (no OS result at all this time), not said twice
            a, info = scan(d, None, "2026-11-10T09:00:00+09:00")
            self.assertEqual(len(a["packages"]), build.PACKAGES_MAX)
            self.assertIn("2026-10-01", info)
            self.assertEqual(info.count(f"「{cut}」より後ろ"), 1)
            # a new list cut elsewhere: only its own cut, no date
            fewer = [{"Name": f"q{i:05d}", "Version": "2.0"} for i in range(build.PACKAGES_MAX + 1)]
            a, info = scan(d, fewer, "2026-11-12T09:00:00+09:00")
            self.assertEqual(a["packages"][-1][0], "q19999")
            self.assertIn("「q19999」より後ろ", info)
            self.assertNotIn(cut, info)
            self.assertNotIn("読めませんでした", info)
            # a complete list read again: nothing said
            a, info = scan(d, [{"Name": "nginx", "Version": "1.24.0"}], "2026-11-15T09:00:00+09:00")
            self.assertEqual(a["packages"], [["nginx", "1.24.0"]])
            self.assertNotIn("packagesCut", a)
            self.assertIsNone(info)
            # a list kept that was never cut: only since when
            a, info = scan(d, [], "2026-11-16T09:00:00+09:00")
            self.assertIn("2026-11-15", info)
            self.assertNotIn("より後ろ", info)

    def test_every_item_of_an_app_names_its_app_and_host_items_name_none(self):
        # a scan replaces only the apps under the folders it read: each item must say whose it is
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "secrets").mkdir()
            (b / "os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
            apps = {"a": "/srv/a", "b": "/srv/b"}
            for app in apps:
                (b / "apps" / app / "docker").mkdir(parents=True)
                (b / "apps" / app / ".ruby-version").write_text("4.0\n")
                (b / "apps" / app / "Gemfile.lock").write_text("GEM\n  specs:\n    rails (8.1.3.1)\n")
                (b / "apps" / app / "docker" / "Dockerfile").write_text("FROM nginx:1.27-alpine\n")
                (b / f"trivy/app-{app}.json").write_text(json.dumps(trivy("bundler", "Gemfile.lock",
                                                         [v("activestorage", "8.1.3.1", ">= 8.1.4.1", "CRITICAL", "GHSA-1")])))
                (b / f"trivy/config-{app}.json").write_text(json.dumps({"Results": [{"Target": "docker/Dockerfile",
                    "Misconfigurations": [{"ID": "DS002", "Title": "root", "Severity": "HIGH", "Status": "FAIL"}]}]}))
                (b / f"secrets/app-{app}.json").write_text(json.dumps([{"RuleID": "aws-access-token",
                                                                        "File": f"/scan/src/{app}/x.rb", "StartLine": 1}]))
            (b / "trivy/images.json").write_text(json.dumps([{"ref": "nginx:1.27-alpine", "file": "image-0.json", "ok": True}]))
            (b / "trivy/image-0.json").write_text(json.dumps({"Results": [{"Vulnerabilities": [
                v("libc", "1", "2", "HIGH", "CVE-1")]}]}))
            (b / "meta.json").write_text(json.dumps({"source": "app01", "kernel": "5.15.0-171-generic",
                                                     "kernels_installed": ["5.15.0-202"], "apps": apps,
                                                     "info": {"containers": [{"name": "web", "image": "nginx:1.27-alpine"}]}}))
            r = build.host_findings(b, db(), TODAY)
        for app, base in apps.items():
            mine = sorted(f["key"] for f in r["findings"] if f.get("app") == base)
            self.assertEqual(mine, ["config|DS002", "eol|rails|8.1", "secret|aws-access-token",
                                    "vuln|bundler|rails", "vuln|image|nginx"], app)
            self.assertEqual(sorted(i["product"] for i in r["inventory"] if i.get("app") == base), ["rails", "ruby"])
        host = sorted(f["key"] for f in r["findings"] if "app" not in f)
        self.assertEqual(host, ["eol|ubuntu|22.04", "reboot|kernel", "vuln|image|nginx"])   # the running container
        self.assertEqual([i["product"] for i in r["inventory"] if "app" not in i], ["ubuntu"])
        # the same card in two apps: two ids, so a new one in the second app is new
        for key in ("vuln|bundler|rails", "eol|rails|8.1"):
            self.assertEqual(len({f["id"] for f in r["findings"] if f["key"] == key}), 2, key)

    def test_the_result_says_what_the_scan_looked_at(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            for app in ("a", "b"):
                (b / "apps" / app).mkdir(parents=True)
                (b / "apps" / app / "Dockerfile").write_text("FROM nginx:1\n")
            (b / "trivy/config-a.json").write_text("{}")                  # b's config check did not finish
            (b / "trivy/images.json").write_text(json.dumps([{"ref": "nginx:1", "file": "image-0.json", "ok": False}]))
            meta = {"source": "app01", "apps": {"a": "/srv/a", "b": "/srv/b"},
                    "roots": ["/srv", 3, "rel"], "unread": ["/srv/x"], "unread_secrets": ["/srv/a/.env", "rel"]}
            (b / "meta.json").write_text(json.dumps(meta))
            scan = build.host_findings(b, db(), TODAY)["scan"]
            self.assertEqual(scan, {"roots": ["/srv"], "unread": ["/srv/x"], "unread_secrets": ["/srv/a/.env"], "secrets": False,
                                    "unscanned_images": ["nginx:1"], "unscanned_config": ["/srv/b"]})
            (b / "secrets").mkdir()
            self.assertTrue(build.host_findings(b, db(), TODAY)["scan"]["secrets"])

    def test_an_image_finding_names_its_image(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "trivy/images.json").write_text(json.dumps([{"ref": "nginx:1", "file": "image-0.json", "ok": True}]))
            (b / "trivy/image-0.json").write_text(json.dumps({"Results": [{"Vulnerabilities": [v("libc", "1", "2", "HIGH", "C")]}]}))
            (b / "meta.json").write_text(json.dumps({"source": "app01", "info": {"containers": [{"name": "w", "image": "nginx:1"}]}}))
            [f] = build.host_findings(b, db(), TODAY)["findings"]
            self.assertEqual(f["image"], "nginx:1")

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            save({"source": "x/y", "findings": []}, Path(d))
            self.assertEqual(load_all(Path(d))[0]["source"], "x/y")


class AlertTest(unittest.TestCase):
    def test_only_new_or_escalated_high_and_critical(self):
        from kiz_core import findings
        old = {"findings": [{"id": "a", "level": "critical"}, {"id": "b", "level": "warning"}]}
        new = {"findings": [{"id": "a", "level": "critical", "title": "A", "asset": "x"},
                            {"id": "b", "level": "high", "title": "B", "asset": "x"},
                            {"id": "c", "level": "warning", "title": "C", "asset": "x"},
                            {"id": "d", "level": "high", "title": "D", "asset": "y"}]}
        self.assertEqual([f["id"] for f in findings.new_alerts(old, new)], ["b", "d"])
        ev = findings.alert_event("prod", findings.new_alerts(old, new))
        self.assertEqual(ev.severity, "high")
        self.assertIn("新しい対応 2 種類", ev.title)


class UsageHistoryTest(unittest.TestCase):
    def test_history_accumulates_and_forecasts(self):
        prev = None
        for d in range(5):  # one scan a day, disk +2 pt/day
            r = {"source": "app01", "history": [{"at": 1_800_000_000 + d * 86400, "values": {"ディスク /": 70 + 2 * d, "メモリ": 30}}]}
            prev = build.with_history(r, prev)
        self.assertEqual(len(prev["history"]), 5)
        t = {c["metric"]: c for c in prev["trends"]}
        self.assertTrue(t["ディスク /"]["rising"])
        self.assertEqual(t["ディスク /"]["daysToLimit"], 6)      # 78% now, +2/day -> 6 days to 90%
        self.assertFalse(t["メモリ"]["rising"])

    def test_single_snapshot_is_learning(self):
        r = build.with_history({"source": "app01", "history": [{"at": 1, "values": {"CPU": 5}}]}, None)
        self.assertTrue(r["trends"][0]["learning"])
        self.assertIn("1 点", r["trends"][0]["note"])

    def test_rescan_same_second_is_deduplicated(self):
        snap = {"at": 5, "values": {"CPU": 5}}
        r = build.with_history({"source": "a", "history": [snap]}, {"history": [snap]})
        self.assertEqual(len(r["history"]), 1)


class CostTest(unittest.TestCase):
    @staticmethod
    def days(n, base=10.0, last7=None):
        start = dt.date(2026, 8, 1)
        out = [[str(start + dt.timedelta(days=i)), base] for i in range(n)]
        if last7 is not None:
            for p in out[-8:-1]:
                p[1] = last7
        return out

    def test_flat_cost_is_not_rising_and_drops_incomplete_last_day(self):
        sr = build.cost_series(self.days(60), "AWS prod", "料金")
        self.assertFalse(sr["rising"])
        self.assertEqual(len(sr["points"]), 59)
        self.assertIn("今月の見込み", sr["note"])

    def test_jump_in_last_week_is_rising(self):
        sr = build.cost_series(self.days(60, 10.0, last7=14.0), "AWS prod", "料金")
        self.assertTrue(sr["rising"])
        self.assertEqual(sr["now"], 14.0)
        self.assertEqual(sr["change"], "+40%")

    def test_small_absolute_change_is_ignored(self):
        self.assertFalse(build.cost_series(self.days(60, 1.0, last7=1.5), "a", "m")["rising"])  # +50% but +0.5 USD

    def test_aws_findings_carry_total_and_top_services(self):
        cost = {"unit": "USD", "daily": self.days(40),
                "services": {"EC2": self.days(40, 6.0), "RDS": self.days(40, 3.0), "S3": self.days(40, 0.5),
                             "Tax": self.days(40, 0.1)}}
        r = build.aws_findings({"cost": cost}, "prod", "AWS prod", db(), TODAY)
        self.assertEqual([t["metric"] for t in r["trends"]],
                         ["料金（1 日あたり・合計）", "料金：EC2", "料金：RDS", "料金：S3"])


class AwsTest(unittest.TestCase):
    def test_lambda_rds_ec2(self):
        inv = {"lambda": [{"name": "old", "runtime": "python3.9", "region": "ap-northeast-1"},
                          {"name": "ancient", "runtime": "python3.6", "region": "ap-northeast-1"},
                          {"name": "image", "runtime": None, "region": "ap-northeast-1"}],
               "rds": [{"name": "db1", "engine": "mysql", "version": "8.4.8", "region": "ap-northeast-1"}],
               "ec2": [{"id": "i-1", "name": "eb-app", "region": "ap-northeast-1",
                        "ami_name": "aws-elasticbeanstalk-amzn-2023.6.2025-eb_ruby32_amazon_linux_2023-hvm"}]}
        r = build.aws_findings(inv, "prod", "AWS prod", db(), TODAY)
        f = {x["asset"]: x for x in r["findings"]}
        self.assertEqual(f["old"]["level"], "critical")          # deprecated 2025-12-15
        self.assertIn("--runtime python3.13", f["old"]["steps"][1]["cmd"])
        self.assertEqual(f["ancient"]["level"], "critical")      # not in endoflife.date: known-dead pattern
        self.assertNotIn("image", f)
        self.assertEqual(len(r["assets"]), 5)
        self.assertEqual({i["product"] for i in r["inventory"]}, {"aws-lambda", "amazon-rds-mysql", "amazon-linux"})



    def rds_steps(self, engine, version, product):
        inv = {"rds": [{"name": "db1", "engine": engine, "version": version, "region": "ap-northeast-1"}]}
        ends = EolDB(fetch=lambda p: [{"cycle": version, "eol": "2026-12-31"}] if p == product else [], cache_dir=None)
        [f] = build.aws_findings(inv, "prod", "AWS prod", ends, TODAY)["findings"]
        return f["steps"]

    def test_an_rds_upgrade_waits_for_the_maintenance_window_and_allows_a_major_version(self):
        # the card said "in the maintenance window" and gave --apply-immediately, and RDS refuses a major version
        # without --allow-major-version-upgrade
        steps = self.rds_steps("mysql", "8.0", "amazon-rds-mysql")
        [cmd] = [s["cmd"] for s in steps if "modify-db" in s["cmd"]]
        self.assertIn("aws rds modify-db-instance --profile prod --region ap-northeast-1 --db-instance-identifier db1 ", cmd)
        self.assertIn("--allow-major-version-upgrade --no-apply-immediately", cmd)
        self.assertTrue(all(s["source"]["url"].startswith("https://docs.aws.amazon.com/") for s in steps))

    def test_a_value_the_user_fills_in_is_no_redirection_for_the_shell(self):
        # "<新しい版> --allow…" copied as it is read a file and wrote one named --allow…
        [rds] = [s["cmd"] for s in self.rds_steps("mysql", "8.0", "amazon-rds-mysql") if s["cmd"]]
        self.assertIn("--engine-version NEW_VERSION ", rds)
        inv = {"lambda": [{"name": "fn", "runtime": "nodejs12.x", "region": "ap-northeast-1"}]}
        ends = EolDB(fetch=lambda p: [{"cycle": "nodejs12.x", "eol": "2026-12-31"}] if p == "aws-lambda" else [], cache_dir=None)
        [f] = build.aws_findings(inv, "prod", "AWS prod", ends, TODAY)["findings"]
        for s in f["steps"] + self.rds_steps("mysql", "8.0", "amazon-rds-mysql"):
            self.assertNotRegex(s["cmd"], "[<>]")
            for name in ("NEW_VERSION", "NEW_RUNTIME"):
                self.assertEqual(name in s["cmd"], name in s["text"], s)   # the words say what to put there

    def test_a_runtime_name_from_endoflife_date_is_one_word_for_the_shell(self):
        inv = {"lambda": [{"name": "fn", "runtime": "nodejs12.x", "region": "ap-northeast-1"}]}
        ends = EolDB(fetch=lambda p: [{"cycle": "nodejs24.x; touch x", "eol": "2030-12-31"}, {"cycle": "nodejs12.x", "eol": "2026-12-31"}]
                     if p == "aws-lambda" else [], cache_dir=None)
        [f] = build.aws_findings(inv, "prod", "AWS prod", ends, TODAY)["findings"]
        self.assertTrue(f["steps"][1]["cmd"].endswith("--runtime 'nodejs24.x; touch x'"), f["steps"][1]["cmd"])

    def test_an_aurora_upgrade_is_of_the_cluster_so_no_instance_command_is_given(self):
        # Aurora's version is its cluster's, and kiz reads only the instances' names
        steps = self.rds_steps("aurora-postgresql", "13", "amazon-aurora-postgresql")
        self.assertFalse([s["cmd"] for s in steps if "modify-db-instance" in s["cmd"]])
        self.assertTrue(any("クラスター" in s["text"] for s in steps))

    def test_an_ubuntu_upgrade_backs_up_and_updates_first(self):
        ends = EolDB(fetch=lambda p: [{"cycle": "22.04", "eol": "2027-01-31"}], cache_dir=None)
        f, _ = build.os_eol(ends, 'ID=ubuntu\nVERSION_ID="22.04"\n', "web", "サーバ", TODAY)
        cmds = [s["cmd"] for s in f["steps"] if s["cmd"]]
        self.assertEqual(cmds, [
            "sudo apt update && sudo apt dist-upgrade -o APT::Get::Always-Include-Phased-Updates=true",
            "sudo do-release-upgrade"])
        self.assertTrue(any("バックアップ" in s["text"] for s in f["steps"]))

    def test_every_aws_item_names_its_region_and_one_name_in_two_regions_is_two(self):
        # a scan replaces only the regions it read; names are unique only within a region
        inv = {"lambda": [{"name": "api", "runtime": "python3.9", "region": "ap-northeast-1"},
                          {"name": "api", "runtime": "python3.6", "region": "us-east-1"},
                          {"name": "img", "runtime": None, "region": "us-east-1"}],
               "rds": [{"name": "db1", "engine": "mysql", "version": "8.4.8", "region": "us-east-1"}],
               "ec2": [{"id": "i-1", "name": "web", "region": "ap-northeast-1", "ami_name": "al2023-ami-2023.6"}]}
        r = build.aws_findings(inv, "prod", "AWS prod", db(), TODAY)
        for kind in ("findings", "inventory", "assets"):
            for item in r[kind]:
                self.assertIn(item.get("region"), ("ap-northeast-1", "us-east-1"), (kind, item))
        self.assertEqual(sorted((a["name"], a["region"]) for a in r["assets"] if a["name"] == "api"),
                         [("api", "ap-northeast-1"), ("api", "us-east-1")])
        self.assertEqual(len({f["id"] for f in r["findings"] if f["asset"] == "api"}), 2)


class NewAlertsTest(unittest.TestCase):
    def test_same_id_in_two_places_is_not_new_again(self):
        from kiz_core.findings import new_alerts
        scan = {"findings": [{"id": "x", "level": "critical"}, {"id": "x", "level": "high"}]}
        self.assertEqual(new_alerts(scan, scan), [])

    def test_cves_of_one_id_in_two_places_count_together(self):
        from kiz_core.findings import new_alerts, to_tell
        old = {"findings": [{"id": "x", "level": "high", "cves": ["CVE-1"]}, {"id": "x", "level": "high", "cves": ["CVE-2"]}]}
        new = {"findings": [{"id": "x", "level": "high", "cves": ["CVE-2"]}, {"id": "x", "level": "high", "cves": ["CVE-1", "CVE-3"]}]}
        self.assertEqual(to_tell(old, new)[1], {"x": ["CVE-3"]})
        self.assertEqual(len(new_alerts(old, new)), 1)

    def test_a_kernel_cve_of_another_server_does_not_hide_one_new_to_this_server(self):
        from kiz_core.findings import to_tell
        old = {"findings": [{"id": "k1", "key": "vuln|kernel", "asset": "web01", "level": "high", "cves": ["CVE-1"]},
                            {"id": "k2", "key": "vuln|kernel", "asset": "web02", "level": "high", "cves": ["CVE-1", "CVE-9"]}]}
        new = {"findings": [{"id": "k1", "key": "vuln|kernel", "asset": "web01", "level": "high", "cves": ["CVE-1", "CVE-9"]},
                            {"id": "k2", "key": "vuln|kernel", "asset": "web02", "level": "high", "cves": ["CVE-1", "CVE-9"]}]}
        self.assertEqual(to_tell(old, new)[1], {"k1": ["CVE-9"]})

    def test_a_cve_on_the_newer_kernel_card_that_was_on_the_install_card_is_not_come(self):
        from kiz_core.findings import new_alerts, to_tell
        old = {"findings": [{"id": "i", "key": "vuln|kernel", "asset": "web01", "level": "critical", "cves": ["CVE-1", "CVE-2"]},
                            {"id": "n", "key": "vuln|kernel|newer", "asset": "web01", "level": "high", "cves": ["CVE-3"]}]}
        new = {"findings": [{"id": "n", "key": "vuln|kernel|newer", "asset": "web01", "level": "critical",
                             "cves": ["CVE-1", "CVE-2", "CVE-3"]}]}
        self.assertEqual(to_tell(old, new)[1], {})
        self.assertEqual(new_alerts(old, new), [])               # Critical before, on the install card

    def test_a_level_gone_up_with_a_cve_come_is_told_as_new(self):
        from kiz_core.findings import alert_event, new_alerts, to_tell
        old = {"findings": [{"id": "x", "level": "high", "title": "openssl に脆弱性", "asset": "web01", "cves": ["CVE-1"]}]}
        new = {"findings": [{"id": "x", "level": "critical", "title": "openssl に脆弱性", "asset": "web01",
                             "cves": ["CVE-1", "CVE-2"]}]}
        alerts = new_alerts(old, new)
        self.assertEqual([f["id"] for f in alerts], ["x"])
        self.assertEqual(to_tell(old, new)[1], {})
        ev = alert_event("web01", alerts, to_tell(old, new)[1])
        self.assertEqual((ev.severity, ev.title), ("critical", "web01: 新しい対応 1 種類"))

    def test_a_level_gone_down_with_a_cve_come_tells_the_cve(self):
        from kiz_core.findings import to_tell
        old = {"findings": [{"id": "x", "level": "critical", "cves": ["CVE-1", "CVE-2"]}]}
        new = {"findings": [{"id": "x", "level": "high", "cves": ["CVE-2", "CVE-3"]}]}
        self.assertEqual(to_tell(old, new)[1], {"x": ["CVE-3"]})

    def test_a_baseline_without_a_cve_list_on_one_side_uses_the_other(self):
        from kiz_core.findings import to_tell
        # the PC's card stored by the kiz before (no list) and the agent's (a list): the agent's says what was told
        known = [{"id": "x", "asset": "web01", "kind": "vuln", "level": "high"},
                 {"id": "x", "asset": "web01", "kind": "vuln", "level": "high", "cves": ["CVE-1"]}]
        new = {"findings": [{"id": "x", "asset": "web01", "kind": "vuln", "level": "high", "cves": ["CVE-1", "CVE-2"]}]}
        self.assertEqual(to_tell(None, new, known)[1], {"x": ["CVE-2"]})
        self.assertEqual(to_tell(None, new, known[:1])[1], {})   # nothing says what it had

    def test_a_restart_card_s_own_rise_is_told_though_the_install_card_was_critical(self):
        from kiz_core.findings import new_alerts
        old = {"findings": [{"id": "i", "key": "vuln|kernel", "asset": "web01", "level": "critical", "cves": ["CVE-1"]},
                            {"id": "r", "key": "vuln|kernel|reboot", "asset": "web01", "level": "high", "cves": ["CVE-2"]}]}
        new = {"findings": [{"id": "i", "key": "vuln|kernel", "asset": "web01", "level": "critical", "cves": ["CVE-1"]},
                            {"id": "r", "key": "vuln|kernel|reboot", "asset": "web01", "level": "critical", "cves": ["CVE-2"]}]}
        self.assertEqual([f["id"] for f in new_alerts(old, new)], ["r"])   # CVE-2 itself became Critical

    def test_a_kernel_card_stored_without_cves_that_rises_is_told(self):
        from kiz_core.findings import new_alerts
        old = {"findings": [{"id": "i", "key": "vuln|kernel", "asset": "web01", "level": "high"},
                            {"id": "r", "key": "vuln|kernel|reboot", "asset": "web01", "level": "critical"}]}
        new = {"findings": [{"id": "i", "key": "vuln|kernel", "asset": "web01", "level": "critical", "cves": ["CVE-1"]},
                            {"id": "r", "key": "vuln|kernel|reboot", "asset": "web01", "level": "critical", "cves": ["CVE-2"]}]}
        self.assertEqual([f["id"] for f in new_alerts(old, new)], ["i"])

    def test_one_id_in_two_places_gaining_different_cves_is_one_line_with_both(self):
        from kiz_core.findings import alert_event, to_tell
        old = {"findings": [{"id": "x", "level": "high", "title": "rack に脆弱性", "asset": "web01", "cves": ["CVE-1"]},
                            {"id": "x", "level": "high", "title": "rack に脆弱性", "asset": "web01", "cves": ["CVE-1"]}]}
        new = {"findings": [{"id": "x", "level": "high", "title": "rack に脆弱性", "asset": "web01", "cves": ["CVE-1", "CVE-3"]},
                            {"id": "x", "level": "high", "title": "rack に脆弱性", "asset": "web01", "cves": ["CVE-1", "CVE-4"]}]}
        alerts, added = to_tell(old, new)
        self.assertEqual(added, {"x": ["CVE-3", "CVE-4"]})
        ev = alert_event("web01", alerts, added)
        self.assertEqual(ev.title, "web01: CVE が増えた対応 1 種類")
        self.assertEqual(ev.message.count("rack に脆弱性"), 1)
        self.assertIn("CVE-3, CVE-4", ev.message)

    def test_a_pc_scan_older_than_the_agent_s_look_shown_tells_nothing_of_the_os(self):
        from kiz_core.findings import os_look, save, to_tell
        card = {"id": "x", "kind": "vuln", "asset": "web01", "level": "high", "title": "openssl に脆弱性",
                "cves": ["CVE-1"]}
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            # the kiz agent looked at 10:00 and CVE-2 was fixed; the PC's scan of 09:00 is stored after it
            save({"source": "kiz-agent-os", "findings": [card], "inventory": [],
                  "assets": [{"name": "web01", "osAt": "2026-12-08T10:00:00+09:00"}]}, d)
            pc = {"source": "web01", "collected": "2026-12-08T09:00:00+09:00", "inventory": [],
                  "findings": [{**card, "level": "critical", "cves": ["CVE-1", "CVE-2"]}],
                  "assets": [{"name": "web01", "packages": [["openssl", "3.0.2"]]}]}
            view = os_look(d, pc)
            before, after = view.before, view.places
            self.assertEqual(after, set())                                   # the dashboard keeps the agent's
            self.assertEqual(to_tell(None, pc, before, after), ([], {}))

    def test_a_look_rewritten_in_place_with_the_same_size_is_read_again(self):
        # kiz-core's round reads each stored result once (findings.reading_once): a file written again in place, as
        # long as before, is the new look
        import os

        from kiz_core.findings import os_look, reading_once, save
        card = {"id": "x", "kind": "vuln", "asset": "web01", "level": "high", "title": "openssl に脆弱性"}
        with tempfile.TemporaryDirectory() as d, reading_once():
            d = Path(d)
            agent = save({"source": "kiz-agent-os", "findings": [card], "inventory": [],
                          "assets": [{"name": "web01", "osAt": "2026-12-08T10:00:00+09:00"}]}, d)
            pc = {"source": "web01", "findings": [], "inventory": [], "assets": [{"name": "web01"}]}
            self.assertEqual([f["id"] for f in os_look(d, pc).shown], ["x"])
            before = agent.stat()
            agent.write_text(agent.read_text().replace('"id": "x"', '"id": "y"'))   # same size, same file
            os.utime(agent, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000))
            self.assertEqual(agent.stat().st_size, before.st_size)
            self.assertEqual([f["id"] for f in os_look(d, pc).shown], ["y"])

    def test_an_id_risen_at_one_place_and_grown_at_another_is_told_risen(self):
        from kiz_core.findings import alert_event, to_tell
        card = {"id": "x", "level": "high", "title": "T", "cves": ["CVE-A"]}
        old = {"findings": [{**card, "asset": "a"}, {**card, "asset": "b"}]}
        new = {"findings": [{**card, "asset": "a", "level": "critical"}, {**card, "asset": "b", "cves": ["CVE-A", "CVE-B"]}]}
        alerts, added = to_tell(old, new)
        self.assertEqual(added, {})
        ev = alert_event("s", alerts, added)
        self.assertEqual((ev.severity, ev.title), ("critical", "s: 新しい対応 1 種類"))

    def test_cards_without_cves_tell_as_before(self):
        from kiz_core.findings import new_alerts, to_tell
        # the OS configuration checks, the restart cards, the AWS end of life: no CVE list
        old = {"findings": [{"id": "s", "level": "high"}]}
        new = {"findings": [{"id": "s", "level": "high"}, {"id": "t", "level": "critical", "title": "T", "asset": "x"}]}
        self.assertEqual([f["id"] for f in new_alerts(old, new)], ["t"])
        self.assertEqual(to_tell(old, new)[1], {})


class AlertEventGrownLinesTest(unittest.TestCase):
    def test_cards_of_one_title_on_one_server_that_gained_other_cves_keep_a_line_each(self):
        # rack in two apps of web01: the same title, each app its own CVE
        cards = [{"id": i, "level": "high", "title": "rack に脆弱性", "asset": "web01"} for i in ("a", "b")]
        from kiz_core.findings import alert_event
        ev = alert_event("web01", cards, {"a": ["CVE-1"], "b": ["CVE-2"]})
        self.assertEqual(ev.title, "web01: CVE が増えた対応 2 種類")
        self.assertIn("・rack に脆弱性（web01）: CVE-1\n・rack に脆弱性（web01）: CVE-2\n", ev.message)


class OsCardsLockTest(unittest.TestCase):
    def test_a_server_named_like_the_lock_file_is_stored_while_the_os_cards_are_locked(self):
        # ingest-host takes the OS cards' lock, then the server's own: a server named ".os-cards" must not wait on it
        import threading

        from kiz_core.findings import os_cards_locked, store
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            def ingest():
                with os_cards_locked(d):
                    store({"source": ".os-cards", "assets": [], "findings": []}, lambda old, new, today: new,
                          directory=d)
            t = threading.Thread(target=ingest, daemon=True)
            t.start()
            t.join(5)
            self.assertFalse(t.is_alive(), "the scan waits on its own lock")
            self.assertTrue((d / ".os-cards.json").exists())


class PublishRetryTest(unittest.TestCase):
    def test_a_channel_that_missed_cves_of_one_id_in_two_places_gets_them_all(self):
        from kiz_core.findings.publish import publish
        card = {"id": "x", "level": "high", "title": "rack に脆弱性", "cves": ["CVE-1"]}
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            unsent = d / "unsent.json"
            before = {"source": "s", "assets": [], "findings": [{**card, "asset": "a"}, {**card, "asset": "b"}]}
            publish(before, d, lambda ev, only=None: {"teams": "ok"}, unsent, "kiz agent", "test")
            grown = {**before, "findings": [{**card, "asset": "a", "cves": ["CVE-1", "CVE-2"]},
                                            {**card, "asset": "b", "cves": ["CVE-1", "CVE-3"]}]}
            publish(grown, d, lambda ev, only=None: {"teams": "error"}, unsent, "kiz agent", "test")
            sent = []
            publish(grown, d, lambda ev, only=None: sent.append(ev) or {"teams": "ok"}, unsent, "kiz agent", "test")
            [ev] = sent
            self.assertIn("CVE-2, CVE-3", ev.message)
            self.assertFalse(unsent.exists())


    def test_a_cve_a_channel_missed_is_sent_again_when_this_scan_names_it_to_other_channels(self):
        # teams missed CVE-2 of x (High: routed to teams). A newer look lost CVE-2, and this scan has it again with a new
        # Critical card: the message names CVE-2 but goes to slack only, so teams still gets CVE-2 on its own
        from kiz_core import router
        from kiz_core.config import Config, Route
        from kiz_core.findings.publish import publish
        got = []

        class Channel:
            def __init__(self, name):
                self.name = name

            def send(self, event):
                got.append((self.name, event))
        cfg = Config(site_name="sample", timezone="Asia/Tokyo", heartbeat_time="09:00",
                     channels={n: Channel(n) for n in ("teams", "slack")},
                     routes=[Route(to=["teams"], severity=["high"]), Route(to=["slack"], severity=["critical"])])
        notify = lambda ev, only=None: router.dispatch(cfg, ev, only)   # noqa: E731 — as serve.py sends
        x = {"id": "x", "level": "high", "title": "openssl に脆弱性", "asset": "web01"}
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            unsent = d / "unsent.json"
            publish({"source": "s", "assets": [], "findings": [{**x, "cves": ["CVE-1"]}]}, d, notify, unsent,
                    "kiz agent", "test")
            unsent.write_text(json.dumps({"teams": ["x CVE-2"]}))
            got.clear()
            publish({"source": "s", "assets": [], "findings": [
                {**x, "cves": ["CVE-1", "CVE-2"]},
                {"id": "y", "level": "critical", "title": "sudo に脆弱性", "asset": "web01", "cves": ["CVE-9"]}]},
                d, notify, unsent, "kiz agent", "test")
            self.assertEqual([ch for ch, ev in got], ["slack", "teams"])
            self.assertIn("・openssl に脆弱性（web01）: CVE-2", next(ev for ch, ev in got if ch == "teams").message)
            self.assertFalse(unsent.exists())


class AppProfileTest(unittest.TestCase):
    def test_languages_stack_and_branch_from_lock_files(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / ".ruby-version").write_text("3.2.2\n")
            (p / "Gemfile.lock").write_text("GEM\n  specs:\n    rails (7.0.8)\n    puma (6.4.0)\n\nBUNDLED WITH\n   2.4.10\n")
            (p / "web").mkdir()
            (p / "web/package-lock.json").write_text(json.dumps({"packages": {"node_modules/express": {"version": "4.18.2"}}}))
            (p / ".kiz-branch").write_text("main")
            r = build.app_profile(p)
        self.assertEqual(r["langs"], [["Ruby", "3.2.2"]])
        self.assertEqual(r["stack"], [["Rails", "7.0.8"], ["Puma", "6.4.0"], ["Bundler", "2.4.10"], ["Express", "4.18.2"]])
        self.assertEqual((r["branch"], r["lockfiles"]), ("main", ["Gemfile.lock", "web/package-lock.json"]))


class WithEolTest(unittest.TestCase):
    def test_known_products_get_dates_others_none(self):
        class DB:
            def lookup(self, product, cycle):
                return {"end": "2026-03-31"} if (product, cycle) == ("ruby", "3.2") else None
        r = build.with_eol([["Ruby", "3.2.0"], ["Puma", "6.4.0"]], DB(), dt.date(2026, 11, 6))
        self.assertEqual(r[0], ["Ruby", "3.2.0", "2026-03-31", -220, "critical"])
        self.assertEqual(r[1], ["Puma", "6.4.0", None, None, None])


FETCH = "git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*'"


class SecretAndRemoteTest(unittest.TestCase):
    def test_secret_finding_never_keeps_the_value(self):
        rep = [{"RuleID": "aws-access-token", "Description": "AWS Access Key", "File": "/scan/src/myapp/config/x.rb",
                "StartLine": 7, "Secret": "REDACTED", "Match": "key = REDACTED"}]
        f = build.secret_findings(rep, "app01", "サーバ", "/srv/myapp", "myapp")[0]
        self.assertEqual((f["kind"], f["key"], f["where"]), ("secret", "secret|aws-access-token", "/srv/myapp/config/x.rb:7"))
        self.assertNotIn("REDACTED", json.dumps(f, ensure_ascii=False))
        self.assertIn("sed -n '7p' /srv/myapp/config/x.rb", [s["cmd"] for s in f["steps"]])

    def test_a_secret_on_a_target_says_it_cannot_be_checked_again_from_kiz_yet(self):
        # ./kiz scan <target> --secrets sends no app files any more: naming it would be a command that checks nothing
        rep = [{"RuleID": "jwt", "File": "/scan/src/app/a.js", "StartLine": 1, "Secret": "REDACTED"}]
        f = build.secret_findings(rep, "app01", "サーバ", "/srv/myapp", "myapp")[0]
        self.assertEqual(f["verify"], "このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で下のコマンドを実行して、この結果を消します（このフォルダとその下の秘密の値の結果は、直していないものも消えます。脆弱性など、ほかの種類の結果は残ります）。対象サーバの秘密の値は、今は kiz が確かめ直せません。")
        self.assertNotIn("./kiz scan", json.dumps(f, ensure_ascii=False))
        # after fixing: the command that drops only these results
        self.assertEqual(f["steps"][-1]["cmd"], "./kiz remove app01 /srv/myapp --secrets")
        # the command drops every app under the folder: the step says so, not "this app" (CodeRabbit, #11)
        self.assertIn("このフォルダ（中のアプリを含む）の秘密の値をすべて直したら", f["steps"][-1]["text"])
        self.assertIn("このフォルダとその下の、直していない秘密の値の結果も消えます", f["steps"][-1]["text"])

    def test_kiz_servers_own_card_names_the_target_the_command_takes(self):
        # stored as "kiz server"; ./kiz remove takes kiz-server (no space)
        rep = [{"RuleID": "jwt", "File": "/scan/src/app/a.js", "StartLine": 1, "Secret": "REDACTED"}]
        f = build.secret_findings(rep, "kiz server", "kiz", "/srv/bot", "bot")[0]
        self.assertEqual(f["steps"][-1]["cmd"], "./kiz remove kiz-server /srv/bot --secrets")

    def test_a_secret_found_by_scan_local_says_how_to_check_again(self):
        # kiz-server: no "--secrets" to remember
        rep = [{"RuleID": "openai-api-key", "File": "/scan/src/bot/.github/x.yml", "StartLine": 3, "Secret": "REDACTED"}]
        f = build.secret_findings(rep, "kiz server", "kiz", "/home/a/work/bot", "bot", rescan="./kiz scan kiz-server")[0]
        text = json.dumps(f, ensure_ascii=False)
        self.assertIn("openai-api-key", f["cause"])                      # the rule is the evidence
        self.assertIn("./kiz scan kiz-server", f["verify"])
        self.assertNotIn("--secrets", text)

    def test_a_secret_card_names_no_tool_and_no_command_to_install(self):
        # the user touches only the dashboard and ./kiz: no scanner's name, no scanner to run by hand
        rep = [{"RuleID": "aws-access-token", "File": "/scan/src/app/config/x.rb", "StartLine": 7, "Secret": "REDACTED"}]
        for rescan in ("", "./kiz scan kiz-server"):
            text = json.dumps(build.secret_findings(rep, "app01", "サーバ", "/srv/myapp", "myapp", rescan)[0],
                              ensure_ascii=False).lower()
            for word in ("gitleaks", "betterleaks", "trivy"):
                self.assertNotIn(word, text, rescan)

    def test_what_kiz_server_receives_from_the_server_is_kept(self):
        # the dashboard shows per server which agent is missing (2026-11-14)
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "meta.json").write_text(json.dumps({"source": "app01"}))
            (b / "monitoring.json").write_text(json.dumps({"wazuh": "active", "zabbix": "none"}))
            info = build.host_findings(b, db())["assets"][0]["info"]
            self.assertEqual(info["監視"], {"wazuh": "active", "zabbix": "none"})
            # the agent's id on kiz server's Wazuh, for a link to its page: digits only (sent by the target)
            (b / "monitoring.json").write_text(json.dumps({"wazuh": "active", "zabbix": "none", "wazuhId": "003"}))
            self.assertEqual(build.host_findings(b, db())["assets"][0]["info"]["監視"],
                             {"wazuh": "active", "zabbix": "none", "wazuhId": "003"})
            for bad in ("../x", "1 2", 3, ["003"], "0" * 9):
                (b / "monitoring.json").write_text(json.dumps({"wazuh": "active", "zabbix": "none", "wazuhId": bad}))
                self.assertNotIn("wazuhId", build.host_findings(b, db())["assets"][0]["info"]["監視"], bad)
            (b / "monitoring.json").write_text(json.dumps({"wazuh": "<script>", "zabbix": 3, "other": "x"}))
            self.assertEqual(build.host_findings(b, db())["assets"][0]["info"]["監視"],
                             {"wazuh": "unknown", "zabbix": "unknown"})   # only what kiz writes
            (b / "monitoring.json").write_text(json.dumps({"wazuh": ["active"], "zabbix": {"a": 1}}))
            self.assertEqual(build.host_findings(b, db())["assets"][0]["info"]["監視"],
                             {"wazuh": "unknown", "zabbix": "unknown"})   # not a word at all (CodeRabbit, PR #2)
            for broken in ("[]", '"active"', "null", "{"):                        # sent by the target: anything
                (b / "monitoring.json").write_text(broken)
                self.assertNotIn("監視", build.host_findings(b, db())["assets"][0]["info"], broken)
            (b / "monitoring.json").unlink()
            self.assertNotIn("監視", build.host_findings(b, db())["assets"][0]["info"])   # an older scan

    def test_the_bundle_says_how_to_look_for_secrets_again(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "secrets").mkdir()
            (b / "secrets" / "app-bot.json").write_text(json.dumps(
                [{"RuleID": "jwt", "File": "/scan/src/app/a.js", "StartLine": 1, "Secret": "REDACTED"}]))
            (b / "meta.json").write_text(json.dumps({"source": "kiz server", "apps": {"bot": "/home/a/work/bot"},
                                                     "secrets": {"rescan": "./kiz scan kiz-server"}}))
            r = build.host_findings(b, db())
            f = next(x for x in r["findings"] if x["kind"] == "secret")
            self.assertEqual(f["where"], "/home/a/work/bot/a.js:1")
            # the app's folder too: ./kiz scan reads only the folders it is given
            self.assertIn("./kiz scan kiz-server /home/a/work/bot で", f["verify"])
            app = next(a for a in r["assets"][0]["info"]["アプリ"] if a["name"] == "bot")
            self.assertEqual(app["secrets"], 1)                          # read from secrets/, so it was checked

    def test_a_secret_report_from_another_server_names_no_command_to_look_again(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "secrets").mkdir()
            (b / "secrets" / "app-bot.json").write_text(json.dumps(
                [{"RuleID": "jwt", "File": "/scan/src/app/a.js", "StartLine": 1, "Secret": "REDACTED"}]))
            (b / "meta.json").write_text(json.dumps({"source": "app01", "apps": {"bot": "/srv/my bot"}}))
            f = next(x for x in build.host_findings(b, db())["findings"] if x["kind"] == "secret")
            self.assertEqual(f["verify"], "このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で下のコマンドを実行して、この結果を消します（このフォルダとその下の秘密の値の結果は、直していないものも消えます。脆弱性など、ほかの種類の結果は残ります）。対象サーバの秘密の値は、今は kiz が確かめ直せません。")
            self.assertNotIn("./kiz scan", json.dumps(f, ensure_ascii=False))
            self.assertEqual(f["steps"][-1]["cmd"], "./kiz remove app01 '/srv/my bot' --secrets")

    def secret_card(self, source, base, file, repo="", remote=""):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "secrets").mkdir()
            (b / "apps" / "bot").mkdir(parents=True)
            if repo:     # the repository the app sits in on the server, and its remote (scan-host)
                (b / "apps" / "bot" / ".kiz-repo").write_text(repo)
            if remote:
                (b / "apps" / "bot" / ".kiz-remote").write_text(remote)
            (b / "secrets" / "app-bot.json").write_text(json.dumps(
                [{"RuleID": "aws-access-token", "File": f"/scan/src/app/{file}", "StartLine": 7, "Secret": "REDACTED"}]))
            meta = {"source": source, "apps": {"bot": base}}
            if source == "kiz server":
                meta["secrets"] = {"rescan": "./kiz scan kiz-server"}
            (b / "meta.json").write_text(json.dumps(meta))
            return next(x for x in build.host_findings(b, db())["findings"] if x["kind"] == "secret")

    def test_a_secret_card_says_how_to_find_and_remove_the_value_from_the_git_history(self):
        # kiz reads the files as they are, never .git: whether the value is in the history is for the user to look up
        for source, base in (("app01", "/srv/my bot"), ("kiz server", "/home/a/work/bot")):
            f = self.secret_card(source, base, "config/my dir/it's x.rb")
            texts, cmds = [s["text"] for s in f["steps"]], [s["cmd"] for s in f["steps"]]
            self.assertNotIn("git の履歴にも残っています", json.dumps(f, ensure_ascii=False), source)
            # after the value is revoked and taken out of the code, before a target's "drop these results"
            # no repository known on the server: the path from the app's folder, the line named by that folder
            # no repository known on the server: the path from the app's folder, the line named by the folder and server
            asset = "'kiz server'" if source == "kiz server" else source
            first = cmds.index(f": '{base} ' {asset} && {FETCH} && git --literal-pathspecs log --all --oneline -- "
                               "'config/my dir/it'\"'\"'s x.rb'")
            self.assertTrue(texts[first - 1].startswith("コードから消し"), source)
            # where: the path is from the app's folder (a repository's top shows nothing for an app in a folder of it)
            self.assertIn("開発環境で、このアプリのリポジトリの clone に移り", texts[first])
            self.assertIn("行は 1 つのリポジトリに 1 行", texts[first])
            # a line for another repository says so: that is no sign of the file in this one
            self.assertIn("「… の clone で実行します」のほかに何も出ず", texts[first])
            # a file renamed, or the value in another file before, is not in git log's lines: no "it is not there"
            self.assertIn("何も出ず、値をほかの名前のファイルでコミットしたこともなければ、ここで終わりです", texts[first])
            self.assertEqual(cmds[first + 1:first + 7], [
                "pipx install git-filter-repo",
                'cd "$(git rev-parse --show-toplevel)" && git clone "$(git remote get-url --push origin)" "../$(basename "$PWD")-history-clean"'
                ' && cd "../$(basename "$PWD")-history-clean"',
                '(umask 077 && "${EDITOR:-vi}" .git/kiz-secret-values.txt)',
                "git filter-repo --sensitive-data-removal --replace-text .git/kiz-secret-values.txt"
                " --replace-message .git/kiz-secret-values.txt",
                "git push --force --mirror origin",
                "rm .git/kiz-secret-values.txt"], source)
            self.assertIn("2.47 以降", texts[first + 1])
            # the fix pushed first (the fresh clone is origin's), and the others stop pushing (a mirror push drops their new branches)
            self.assertIn("コードから値を消した変更をコミットして push し、ほかの人には、終わるまで push を止めてもらいます", texts[first + 2])
            self.assertIn("自動で push するもの（CI など）も止めます", texts[first + 2])
            # a value starting regex: or glob: is no literal for git filter-repo
            self.assertIn("literal:値==>***REMOVED*** の形で書いて", texts[first + 3])
            self.assertIn("元に戻せません", texts[first + 4])
            # a branch turned down (protected) keeps the value: said, with what to do
            self.assertIn("ほかのブランチやタグが断られたら", texts[first + 5])
            self.assertEqual(texts[first + 6], "送れたら、値を書いたファイルを消します。")
            # the others' clones and GitHub's copies keep it: said, with nothing to run
            self.assertEqual(cmds[first + 7], "", source)
            self.assertIn("clone し直して", texts[first + 7])
            self.assertIn("GitHub Support", texts[first + 7])
            if source == "kiz server":
                self.assertEqual(len(cmds), first + 8)
            else:
                self.assertEqual(cmds[first + 8:], ["./kiz remove app01 '/srv/my bot' --secrets"])

    def test_the_history_check_names_the_repository_and_takes_the_path_from_its_top(self):
        # one line per repository: the same file name in two repositories is two lines, and a line with the
        # repository's URL looks only in a clone of it; it runs from anywhere in the clone
        log = "git --literal-pathspecs log --all --oneline -- "
        top = '(cd "$(git rev-parse --show-toplevel)" && '
        origin = ('u="$(git config --get-all remote.origin.url | head -n 1 | sed -E '
                  "'s#^(ssh://)?git@([^:/]+)[:/]#https://\\2/#; s#^https?://([^@/]+@)?#https://#; s#(\\.git)?/?$##')\"; ")

        def only_in(url, path):
            return (f'if [ "$u" = {url} ]; then {top}{FETCH} && {log}{path}); '
                    f"else echo '{url} の clone で実行します（ここの origin: '\"$u\"'）'; fi")
        cases = {
            "a sub-project": (("/srv/mono/apps/bot", "/srv/mono", "https://github.com/acme/mono"),
                              f": '/srv/mono/apps/bot '; {origin}{only_in('https://github.com/acme/mono', 'apps/bot/config/x.rb')}"),
            "the repository itself": (("/srv/bot", "/srv/bot", "https://github.com/acme/bot"),
                                      f": '/srv/bot '; {origin}{only_in('https://github.com/acme/bot', 'config/x.rb')}"),
            # a name that ends in a space, as scan-host wrote it (no newline)
            "a space at the end": (("/srv/mono /apps/bot", "/srv/mono ", "https://github.com/acme/mono"),
                                   f": '/srv/mono /apps/bot '; {origin}{only_in('https://github.com/acme/mono', 'apps/bot/config/x.rb')}"),
            # a repository whose remote kiz could not read: still from its top, named by the server too
            "no remote": (("/srv/mono/apps/bot", "/srv/mono", ""), f": '/srv/mono/apps/bot ' app01 && {top}{FETCH} && {log}apps/bot/config/x.rb)"),
            # a repository folder that is not above the app (sent by the server): not used
            "not above": (("/srv/bot", "/srv/other", "https://github.com/acme/other"), f": '/srv/bot ' app01 && {FETCH} && {log}config/x.rb"),
            "no repository": (("/srv/bot", "", ""), f": '/srv/bot ' app01 && {FETCH} && {log}config/x.rb"),
        }
        for name, ((base, repo, remote), want) in cases.items():
            with self.subTest(name):
                f = self.secret_card("app01", base, "config/x.rb", repo, remote)
                self.assertIn(want, [s["cmd"] for s in f["steps"]])

    def test_an_app_inside_a_repository_is_named_with_the_repository(self):
        # "front" or "web" alone does not say which project it is
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            apps = {"front": ("/h/ghq/mono/front", "/h/ghq/mono"),
                    "mono": ("/h/ghq/mono", "/h/ghq/mono"),
                    "forms-api": ("/h/ghq/sample/forms/api", "/h/ghq/sample"),
                    "app": ("/h/work/data/app", None)}
            for name, (_, root) in apps.items():
                (b / "apps" / name).mkdir(parents=True)
                if root:
                    (b / "apps" / name / ".kiz-repo").write_text(root)
            (b / "meta.json").write_text(json.dumps({"source": "kiz server", "apps": {n: v[0] for n, v in apps.items()}}))
            r = build.host_findings(b, db())
            names = {a["dir"]: a["name"] for a in r["assets"][0]["info"]["アプリ"]}
        self.assertEqual(names, {"/h/ghq/mono/front": "mono/front", "/h/ghq/mono": "mono",
                                 "/h/ghq/sample/forms/api": "sample/forms/api", "/h/work/data/app": "app"})

    def test_without_a_repository_the_name_starts_at_the_scanned_folder(self):
        # ./kiz scan host batch01 /srv/scripts: "shop", "blog/front" (not "front")
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            apps = {"front": "/srv/scripts/blog/front", "shop": "/srv/scripts/shop", "scripts": "/srv/scripts"}
            for name in apps:
                (b / "apps" / name).mkdir(parents=True)
                (b / "apps" / name / ".kiz-root").write_text("/srv/scripts")
            (b / "meta.json").write_text(json.dumps({"source": "batch01", "apps": apps}))
            names = {a["dir"]: a["name"] for a in build.host_findings(b, db())["assets"][0]["info"]["アプリ"]}
        self.assertEqual(names, {"/srv/scripts/blog/front": "blog/front", "/srv/scripts/shop": "shop",
                                 "/srv/scripts": "scripts"})

    def test_a_repository_root_that_is_not_above_the_app_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "apps" / "web").mkdir(parents=True)
            (b / "apps" / "web" / ".kiz-repo").write_text("/elsewhere/repo")
            (b / "meta.json").write_text(json.dumps({"source": "kiz server", "apps": {"web": "/h/mono/web"}}))
            [app] = build.host_findings(b, db())["assets"][0]["info"]["アプリ"]
        self.assertEqual(app["name"], "web")

    def test_remote_link_must_be_plain_https(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "apps" / "myapp"
            p.mkdir(parents=True)
            (p / ".kiz-remote").write_text("https://github.com/acme/myapp")
            self.assertEqual(build._remote(Path(d), "myapp"), "https://github.com/acme/myapp")
            (p / ".kiz-remote").write_text("javascript:alert(1)")
            self.assertEqual(build._remote(Path(d), "myapp"), "")





class CopyableCommandsTest(unittest.TestCase):
    """The commands the dashboard offers to copy are run by a person: every value in them is quoted,
    so a folder or a name with a space or ";" stays one word (and runs nothing else)."""

    NASTY = "/srv/my app;touch /tmp/kiz-x"

    def words(self, cmd):
        import shlex
        return shlex.split(cmd)

    def test_the_app_folder_in_a_fix_command(self):
        rep = trivy("bundler", "Gemfile.lock", [
            {"PkgName": "rack", "InstalledVersion": "3.2.7", "FixedVersion": ">= 3.2.8", "Severity": "HIGH",
             "VulnerabilityID": "GHSA-3", "Title": "t"}])
        f = build.vuln_findings(rep, "app01", "サーバ", self.NASTY, "myapp")[0]
        self.assertEqual(self.words(f["steps"][0]["cmd"])[:3], ["cd", self.NASTY, "&&"])

    def test_aws_names_profiles_and_regions(self):
        inv = {"lambda": [{"name": "old;id", "runtime": "python3.9", "region": "ap-northeast-1"}],
               "rds": [{"name": "db 1", "engine": "mysql", "version": "8.4.8", "region": "ap-northeast-1"}]}
        r = build.aws_findings(inv, "my profile", "AWS prod", db(), TODAY)
        cmds = {x["asset"]: x["steps"][1]["cmd"] for x in r["findings"] if x["asset"] in ("old;id",)}
        w = self.words(cmds["old;id"])
        self.assertEqual(w[w.index("--profile") + 1], "my profile")
        self.assertEqual(w[w.index("--function-name") + 1], "old;id")

    def test_ec2_shows_the_last_start_in_the_time_zone(self):
        from zoneinfo import ZoneInfo
        inv = {"ec2": [{"id": "i-1", "name": "web", "region": "ap-northeast-1", "launched": "2026-11-18T23:30:00+00:00"},
                       {"id": "i-2", "region": "ap-northeast-1"}]}
        r = build.aws_findings(inv, "prod", "AWS prod", db(), TODAY, tz=ZoneInfo("Asia/Tokyo"))
        info = {a["name"]: a["info"] for a in r["assets"]}
        self.assertEqual(info["web"]["最終起動"], "2026-11-19 08:30")
        self.assertEqual(info["i-2"]["最終起動"], "")

    def test_docker_build_folders(self):
        from kiz_core.findings import docker
        report = {"Results": [{"Target": "Dockerfile", "Type": "dockerfile", "Misconfigurations": [
            {"ID": "DS002", "Title": "root", "Severity": "HIGH", "Status": "FAIL", "Resolution": "USER",
             "CauseMetadata": {"StartLine": 7}}]}]}
        f = docker.config_findings(report, "app01", "サーバ", self.NASTY, "myapp")[0]
        self.assertEqual(self.words(f["steps"][1]["cmd"])[:3], ["cd", self.NASTY, "&&"])

    def test_the_server_name_in_the_down_runbook(self):
        from kiz_core.dashboard import runbook
        steps = runbook._down("Zabbix agent is not available", "web 01;id", False)["steps"]
        self.assertEqual(self.words(steps[0]["cmd"]), ["ssh", "--", "web 01;id", "uptime"])
        # quoting is not enough for ssh: a name like "-oProxyCommand=..." would still be an option
        steps = runbook._down("Zabbix agent is not available", "-oProxyCommand=touch /tmp/x", False)["steps"]
        self.assertEqual(self.words(steps[0]["cmd"])[:2], ["ssh", "--"])


if __name__ == "__main__":
    unittest.main()

"""The kernel's vulnerabilities on an Ubuntu server (docs/decisions.md 78.): only the kernel it runs counts, each CVE
once, on one of three cards: the fixed kernel is installed and waits for a restart; a newer kernel of another line is
installed on which Trivy does not name it, so a restart may fix it; or the fixed kernel is not installed.

The report is the pinned Trivy's (0.76.2) own, cut down (fixtures/trivy-ubuntu-24.04-aws-kernels.json): ubuntu:24.04's
dpkg database with the AWS kernels 6.8.0-1008 (image, modules, headers, tools, modules-extra, linux-aws-headers),
6.8.0-1069 (image, modules, headers) and 7.0.0-1018 (image, modules), the meta packages linux-aws, linux-image-aws and
linux-headers-aws, and linux-libc-dev, judged on 2026-12-04. Of its vulnerabilities six CVEs are kept: four fixed by
6.8.0-1009.9 or 6.8.0-1011.12 (so by 1069 too), two fixed by 6.8.0-1070.76 (not installed). The meta packages
already point to 7.0 (Ubuntu 24.04's AWS kernel moved to it), and Trivy names none of the six on 7.0.0-1018."""

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from kiz_core.findings import build
from kiz_core.findings.eol import EolDB

FIXTURE = Path(__file__).parent / "fixtures/trivy-ubuntu-24.04-aws-kernels.json"
BY_1069 = {"CVE-2024-26952", "CVE-2024-35863", "CVE-2020-12351", "CVE-2023-52699"}
BY_1070 = {"CVE-2026-63825", "CVE-2026-64523"}
CORE = Path(__file__).resolve().parents[1]
NO_7_0 = lambda n: "7.0.0-1018" in n           # noqa: E731  the server before the update that brought 7.0 in


def report(drop=lambda p: False):
    """the fixture, without the packages drop() names (and their vulnerabilities)"""
    r = json.loads(FIXTURE.read_text())
    res = r["Results"][0]
    res["Packages"] = [p for p in res["Packages"] if not drop(p["Name"])]
    res["Vulnerabilities"] = [v for v in res["Vulnerabilities"] if not drop(v["PkgName"])]
    return r


def kernel_cards(r, release):
    cards, known, _ = build.kernel_findings(r, release, "web01", "サーバ")
    return {c["key"]: c for c in cards}, known


def with_vulns(r, *vulns):
    """the report with more vulnerabilities, each a copy of the fixture's first one with the fields given"""
    res = r["Results"][0]
    res["Vulnerabilities"] += [{**res["Vulnerabilities"][0], **v} for v in vulns]
    return r


def renamed(r, old, new):
    """the report with a package renamed (and its vulnerabilities)"""
    res = r["Results"][0]
    for x in res["Packages"]:
        x["Name"] = new if x["Name"] == old else x["Name"]
    for v in res["Vulnerabilities"]:
        v["PkgName"] = new if v["PkgName"] == old else v["PkgName"]
    return r


def as_generic(r):
    """the report as of a server with Ubuntu's generic kernels: source linux (the image signed apart, linux-signed),
    the HWE line linux-hwe-7.0, the meta packages linux-generic-hwe-24.04 and its image and headers"""
    text = json.dumps(r)
    for old, new in [('"linux-meta-aws-7.0"', '"linux-meta-hwe-7.0"'), ('"linux-aws-7.0"', '"linux-hwe-7.0"'),
                     ('"linux-signed-aws-7.0"', '"linux-signed-hwe-7.0"'), ('"linux-signed-aws"', '"linux-signed"'),
                     ('"linux-image-aws"', '"linux-image-generic-hwe-24.04"'),
                     ('"linux-headers-aws"', '"linux-headers-generic-hwe-24.04"'), ('"linux-aws"', '"linux"'),
                     ("linux-aws-headers-6.8.0-1008", "linux-headers-6.8.0-1008"), ('-aws"', '-generic"')]:
        text = text.replace(old, new)
    r = json.loads(text)
    meta = next(p for p in r["Results"][0]["Packages"] if p["Name"] == "linux" and p["SrcName"] == "linux-meta-hwe-7.0")
    meta["Name"] = "linux-generic-hwe-24.04"
    return r


def cves(card):
    """the CVEs a card's evidence names (each line starts with one)"""
    return {line.split()[0] for line in card["evidence"] if line.startswith("CVE-")}


class RunningKernelTest(unittest.TestCase):

    def test_running_an_old_kernel_with_a_newer_one_installed_splits_the_cves_by_whether_it_fixes_them(self):
        cards, known = kernel_cards(report(NO_7_0), "6.8.0-1008-aws")
        self.assertTrue(known)
        self.assertEqual(set(cards), {"vuln|kernel", "vuln|kernel|reboot"})
        reboot, missing = cards["vuln|kernel|reboot"], cards["vuln|kernel"]
        # each CVE once, though Trivy names it on all six packages of the running ABI
        self.assertEqual(cves(reboot), BY_1069)
        self.assertEqual(len(reboot["evidence"]), 4)
        self.assertEqual(cves(missing), BY_1070)
        self.assertEqual(len(missing["evidence"]), 2)
        self.assertEqual((reboot["level"], missing["level"]), ("critical", "critical"))
        self.assertEqual((reboot["kind"], missing["kind"], reboot["asset"]), ("vuln", "vuln", "web01"))
        self.assertNotIn("app", reboot)
        # the words the user chose (2026-12-05): no promise kiz has not checked
        self.assertEqual(missing["steps"][0]["text"], "カーネルをアップデートしてください")
        self.assertEqual((missing["verify"], reboot["verify"]), ("再起動後、kiz の報告を確認してください",) * 2)
        self.assertEqual(reboot["where"], "web01（カーネル 6.8.0-1008-aws → linux-aws 6.8.0-1069.74）")
        # what the operator runs: the installed meta packages pull the new kernel in, then a restart
        self.assertEqual([s["cmd"] for s in missing["steps"]],
                         ["sudo apt-get update && sudo apt-get install --only-upgrade --no-remove "
                          "linux-aws linux-headers-aws linux-image-aws", "sudo reboot", "uname -r"])
        self.assertEqual([s["cmd"] for s in reboot["steps"]], ["sudo reboot", "uname -r"])
        self.assertIn("6.8.0-1008-aws", missing["where"])
        self.assertIn("6.8.0-1070.76", missing["cause"])
        self.assertIn("6.8.0-1069.74", reboot["cause"])
        self.assertIn("Livepatch", missing["cause"])
        self.assertNotEqual(reboot["id"], missing["id"])

    def test_a_newer_line_installed_says_the_running_kernel_s_cves_and_that_the_restart_judges_it_again(self):
        # the update brought 7.0 in (the meta packages moved to it), the server still runs 6.8.0-1008: the restart
        # boots 7.0 (GRUB picks the newest), so 1069 having a fix says nothing of what runs after it
        cards, known = kernel_cards(report(), "6.8.0-1008-aws")
        self.assertTrue(known)
        self.assertEqual(set(cards), {"vuln|kernel|newer"})
        newer = cards["vuln|kernel|newer"]
        self.assertEqual(cves(newer), BY_1069 | BY_1070)
        self.assertEqual(len(newer["evidence"]), 6)
        self.assertEqual(newer["title"], "カーネルに脆弱性（再起動したら、新しいカーネルで判定し直す）")
        self.assertEqual(newer["level"], "critical")
        # no command that installs nothing: the meta packages already point to 7.0
        self.assertEqual([s["cmd"] for s in newer["steps"]], ["sudo reboot", "uname -r", ""])
        # the words the user chose (2026-12-05); the server's own kernel names only where each server's line shows
        self.assertEqual(newer["where"], "web01（カーネル 6.8.0-1008-aws → 7.0.0-1018-aws）")
        self.assertEqual(newer["next"], "新しいカーネルを導入してください")
        self.assertEqual([s["text"] for s in newer["steps"][1:]],
                         ["動いているカーネルを確かめます（入っているいちばん新しいカーネルは「対象」に書いてあります）。",
                          "更新後、kiz の報告を確認してください"])
        self.assertEqual(newer["cause"],
                         "web01 はカーネル 6.8.0-1008-aws（linux-aws 6.8.0-1008.8）で動いていて、この脆弱性があります。"
                         "入っている中でいちばん新しいカーネルは 7.0.0-1018-aws（linux-aws-7.0 7.0.0-1018.19~24.04.1）です。"
                         "Ubuntu は初期設定では、再起動するといちばん新しいカーネルで動きます。更新後、kiz の報告を確認してください")
        self.assertEqual(newer["verify"], "再起動後、kiz の報告を確認してください")
        self.assertNotRegex(newer["title"] + newer["cause"] + newer["causeMany"], "直[るっりら]|かもしれ")

    def test_a_cve_trivy_names_on_the_newer_line_too_still_needs_a_fixed_kernel_installed(self):
        r = with_vulns(report(), {"PkgName": "linux-modules-7.0.0-1018-aws", "VulnerabilityID": "CVE-2026-63825",
                                  "InstalledVersion": "7.0.0-1018.19~24.04.1", "FixedVersion": "7.0.0-1020.21~24.04.1",
                                  "Severity": "HIGH"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(set(cards), {"vuln|kernel", "vuln|kernel|newer"})
        self.assertEqual(cves(cards["vuln|kernel"]), {"CVE-2026-63825"})
        # the fix to install is the newer line's: 6.8's (1070) is not what the meta packages bring
        self.assertEqual(cards["vuln|kernel"]["cause"],
                         "web01 はカーネル 6.8.0-1008-aws（linux-aws 6.8.0-1008.8）で動いていて、この脆弱性があります。"
                         "入っている中でいちばん新しいカーネル 7.0.0-1018-aws（linux-aws-7.0 7.0.0-1018.19~24.04.1）にも、"
                         "Trivy はこの脆弱性を出しています（修正版は linux-aws-7.0 7.0.0-1020.21~24.04.1 以上）。"
                         "Livepatch で当てた修正は見ていません。")
        self.assertEqual(cves(cards["vuln|kernel|newer"]), BY_1069 | {"CVE-2026-64523"})

    def test_a_newer_line_that_cannot_boot_or_is_of_another_flavour_is_not_what_boots_next(self):
        for case, r in [("no image", report(lambda n: n == "linux-image-7.0.0-1018-aws")),
                        ("no modules", report(lambda n: n == "linux-modules-7.0.0-1018-aws")),
                        ("generic", renamed(renamed(report(), "linux-image-7.0.0-1018-aws", "linux-image-7.0.0-1018-generic"),
                                            "linux-modules-7.0.0-1018-aws", "linux-modules-7.0.0-1018-generic"))]:
            with self.subTest(case=case):
                cards, _ = kernel_cards(r, "6.8.0-1008-aws")
                self.assertEqual(set(cards), {"vuln|kernel", "vuln|kernel|reboot"})
                self.assertEqual(cves(cards["vuln|kernel"]), BY_1070)

    def test_running_the_newest_installed_kernel_leaves_only_what_no_installed_kernel_fixes(self):
        cards, known = kernel_cards(report(NO_7_0), "6.8.0-1069-aws")
        self.assertTrue(known)
        self.assertEqual(set(cards), {"vuln|kernel"})            # the old 1008 left installed is not running
        self.assertEqual(cves(cards["vuln|kernel"]), BY_1070)
        cards, _ = kernel_cards(report(), "6.8.0-1069-aws")
        self.assertEqual(set(cards), {"vuln|kernel|newer"})
        self.assertEqual(cves(cards["vuln|kernel|newer"]), BY_1070)

    def test_a_cve_trivy_names_on_the_newer_line_that_boots_next_is_not_fixed_by_restarting(self):
        # GRUB boots the newest kernel, 7.0: a CVE 1069 fixes but 7.0 has is still there after the restart
        r = with_vulns(report(), {"PkgName": "linux-modules-7.0.0-1018-aws", "VulnerabilityID": "CVE-2024-26952",
                                  "InstalledVersion": "7.0.0-1018.19~24.04.1", "FixedVersion": "7.0.0-1020.21~24.04.1"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(set(cards), {"vuln|kernel", "vuln|kernel|newer"})
        self.assertEqual(cves(cards["vuln|kernel"]), {"CVE-2024-26952"})
        self.assertEqual(cves(cards["vuln|kernel|newer"]), (BY_1069 | BY_1070) - {"CVE-2024-26952"})

    def test_a_cve_named_twice_counts_by_its_later_fix_and_its_higher_severity(self):
        # CVE-2024-26952 is CRITICAL on the other packages: the later fix comes with HIGH on linux-tools
        r = with_vulns(report(NO_7_0), {"PkgName": "linux-tools-6.8.0-1008-aws", "VulnerabilityID": "CVE-2024-26952",
                                        "FixedVersion": "6.8.0-1075.1", "Severity": "HIGH"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cves(cards["vuln|kernel"]), BY_1070 | {"CVE-2024-26952"})
        self.assertEqual(cves(cards["vuln|kernel|reboot"]), BY_1069 - {"CVE-2024-26952"})
        [line] = [e for e in cards["vuln|kernel"]["evidence"] if e.startswith("CVE-2024-26952")]
        self.assertIn("CRITICAL", line)
        self.assertIn("6.8.0-1075.1", cards["vuln|kernel"]["cause"])

    def test_odd_entries_in_trivy_s_report_are_skipped_and_the_rest_judged(self):
        r = with_vulns(report(NO_7_0), {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": None},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0004", "FixedVersion": 6},
                       {"PkgName": ["linux-modules-6.8.0-1008-aws"], "VulnerabilityID": "CVE-2099-0006"},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0007", "Severity": ["HIGH"]},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0008",
                        "FixedVersion": "6.8.0-1080.1", "Title": 42, "CVSS": {}})
        r["Results"][0]["Packages"].append({"Name": "linux-modules-6.8.0-1001-aws", "SrcName": 7, "Version": "6.8.0"})
        cards, known = kernel_cards(r, "6.8.0-1008-aws")
        self.assertTrue(known)
        self.assertEqual(cves(cards["vuln|kernel"]) | cves(cards["vuln|kernel|reboot"]),
                         BY_1069 | BY_1070 | {"CVE-2099-0008"})

    def test_a_running_kernel_whose_version_is_not_in_the_list_is_not_known(self):
        r = report(NO_7_0)
        for x in r["Results"][0]["Packages"]:
            if x["Name"].endswith("-1008-aws"):
                x.update(Version="", Release="", SrcVersion="", SrcRelease="")
        self.assertEqual(kernel_cards(r, "6.8.0-1008-aws"), ({}, False))

    def test_a_meta_package_name_not_of_debian_s_grammar_is_left_out_of_the_command(self):
        r = report(NO_7_0)
        # a Debian package name: lower case letters, digits, + - . only, two characters at least, alphanumeric first
        for name in ("linux-aws;touch /tmp/x", "a", "-linux"):
            r["Results"][0]["Packages"].append({"Name": name, "SrcName": "linux-meta-aws", "Version": "6.8.0.1069.70"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cards["vuln|kernel"]["steps"][0]["cmd"],
                         "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove "
                         "linux-aws linux-headers-aws linux-image-aws")

    def test_a_server_with_ubuntu_s_generic_kernels_is_judged_the_same(self):
        cards, known = kernel_cards(as_generic(report()), "6.8.0-1008-generic")
        self.assertTrue(known)
        self.assertEqual(set(cards), {"vuln|kernel|newer"})
        self.assertEqual(cves(cards["vuln|kernel|newer"]), BY_1069 | BY_1070)
        self.assertIn("7.0.0-1018-generic", cards["vuln|kernel|newer"]["where"])
        cards, _ = kernel_cards(as_generic(report(NO_7_0)), "6.8.0-1008-generic")
        self.assertEqual(cves(cards["vuln|kernel|reboot"]), BY_1069)
        self.assertEqual(cards["vuln|kernel"]["steps"][0]["cmd"],
                         "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove "
                         "linux-generic-hwe-24.04 linux-headers-generic-hwe-24.04 linux-image-generic-hwe-24.04")

    def test_a_kernel_of_another_line_with_the_same_flavour_running_shows_nothing_of_the_6_8_line(self):
        cards, known = kernel_cards(report(), "7.0.0-1018-aws")
        self.assertTrue(known)
        self.assertEqual(cards, {})

    def test_a_reboot_card_needs_the_fixed_kernel_s_modules_and_image_not_only_its_headers(self):
        for case, drop in [("headers only", ("linux-modules-6.8.0-1069-aws", "linux-image-6.8.0-1069-aws")),
                           ("no image", ("linux-image-6.8.0-1069-aws",)),
                           ("no modules", ("linux-modules-6.8.0-1069-aws",))]:
            with self.subTest(case=case):
                cards, _ = kernel_cards(report(lambda n: NO_7_0(n) or n in drop), "6.8.0-1008-aws")
                self.assertEqual(set(cards), {"vuln|kernel"})
                self.assertEqual(cves(cards["vuln|kernel"]), BY_1069 | BY_1070)
        # the same source's kernel of another flavour (generic-64k beside generic) does not boot as this one
        r = renamed(renamed(report(NO_7_0), "linux-image-6.8.0-1069-aws", "linux-image-6.8.0-1069-aws-64k"),
                    "linux-modules-6.8.0-1069-aws", "linux-modules-6.8.0-1069-aws-64k")
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(set(cards), {"vuln|kernel"})

    def test_an_unsigned_image_boots_too(self):
        r = renamed(report(NO_7_0), "linux-image-6.8.0-1069-aws", "linux-image-unsigned-6.8.0-1069-aws")
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cves(cards["vuln|kernel|reboot"]), BY_1069)

    def test_a_kernel_of_exactly_the_fixed_version_fixes_it(self):
        r = with_vulns(report(NO_7_0), {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0001",
                                        "FixedVersion": "6.8.0-1069.74", "Severity": "HIGH"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cves(cards["vuln|kernel|reboot"]), BY_1069 | {"CVE-2099-0001"})

    def test_only_high_and_critical_with_a_fix_count_and_the_level_is_the_highest(self):
        r = report(NO_7_0)
        for v in r["Results"][0]["Vulnerabilities"]:
            if v["VulnerabilityID"] in BY_1070:
                v["Severity"] = "HIGH"
        r = with_vulns(r, {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0002",
                           "FixedVersion": "6.8.0-1080.1", "Severity": "MEDIUM"},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0003",
                        "FixedVersion": "", "Severity": "CRITICAL"})
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cves(cards["vuln|kernel"]), BY_1070)
        self.assertEqual(cards["vuln|kernel"]["level"], "high")

    def test_more_than_eight_cves_show_the_eight_highest_and_how_many_more(self):
        r = with_vulns(report(NO_7_0), *({"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": f"CVE-2099-{i:04}",
                                          "FixedVersion": "6.8.0-1080.1", "Severity": "HIGH", "CVSS": {}}
                                         for i in range(10)))
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        evidence = cards["vuln|kernel"]["evidence"]
        self.assertEqual(len(evidence), 9)
        self.assertEqual(evidence[-1], "…ほか 4 件")
        self.assertEqual(cves(cards["vuln|kernel"]) & BY_1070, BY_1070)   # the ones with the highest CVSS first

    def test_a_running_kernel_not_in_the_package_list_is_not_known(self):
        for release in ("6.18.58.1-microsoft-standard-WSL2", ""):
            with self.subTest(release=release):
                self.assertEqual(kernel_cards(report(), release), ({}, False))

    def test_a_running_kernel_whose_only_package_is_the_signed_image_is_not_known(self):
        # linux-signed-* has no advisories: none found there would not be "no vulnerability"
        cards, known = kernel_cards(report(lambda n: n.endswith("-1008-aws") and not n.startswith("linux-image-")
                                           or n == "linux-aws-headers-6.8.0-1008"), "6.8.0-1008-aws")
        self.assertEqual((cards, known), ({}, False))

    def test_without_a_meta_package_the_card_says_how_to_install_a_kernel_without_a_command(self):
        cards, _ = kernel_cards(report(lambda n: NO_7_0(n) or n in ("linux-aws", "linux-image-aws", "linux-headers-aws")),
                                "6.8.0-1069-aws")
        first = cards["vuln|kernel"]["steps"][0]
        self.assertEqual(first["cmd"], "")
        self.assertIn("メタパッケージ", first["text"])

    def test_linux_libc_dev_gets_no_package_card_whatever_the_kernel_s_flavour(self):
        # its CVEs are the kernel's (source linux): the headers it holds are not the running kernel
        for case, r in [("aws", report()), ("generic", as_generic(report()))]:
            with self.subTest(case=case):
                r = with_vulns(r, {"PkgName": "linux-libc-dev", "VulnerabilityID": "CVE-2099-0005",
                                   "InstalledVersion": "6.8.0-151.151", "FixedVersion": "6.8.0-152.152"})
                found = build.vuln_findings(r, "web01", "サーバ", "", None)
                self.assertEqual([f["key"] for f in found if "linux" in f["key"]], [])

    def test_the_kernel_s_packages_get_no_package_card_of_their_own(self):
        # GCP's and Azure's headers, cloud-tools and buildinfo are named apart from the image: their source tells
        r = renamed(renamed(report(NO_7_0), "linux-aws-headers-6.8.0-1008", "linux-gcp-headers-6.8.0-1008"),
                    "linux-tools-6.8.0-1008-aws", "linux-cloud-tools-6.8.0-1008-aws")
        found = build.vuln_findings(r, "web01", "サーバ", "", None)
        self.assertEqual([f for f in found if "linux" in f["key"]], [])
        cards, _ = kernel_cards(r, "6.8.0-1008-aws")
        self.assertEqual(cves(cards["vuln|kernel|reboot"]), BY_1069)

    def test_a_server_that_is_not_ubuntu_gets_no_kernel_card_and_is_not_said_unknown(self):
        r = report()
        r["Results"][0]["Type"] = "debian"
        self.assertEqual(kernel_cards(r, "6.8.0-1008-aws"), ({}, True))
        self.assertEqual([f for f in build.vuln_findings(r, "web01", "サーバ", "", None) if "linux" in f["key"]], [])


class DebianVersionTest(unittest.TestCase):
    """dpkg's order (Debian Policy 5.6.12), which apt and Trivy compare the kernel's versions by"""

    def test_versions_compare_as_dpkg_compares_them(self):
        for older, newer in [("6.8.0-1069.74", "6.8.0-1070.76"), ("6.8.0-1009.9", "6.8.0-1011.12"),
                             ("7.0.0-1018.19~24.04.1", "7.0.0-1018.19"), ("1.0~rc1", "1.0"), ("1.0", "1.0+b1"),
                             ("1.9", "2:1.0"), ("1.0-1", "1.0-1ubuntu1"), ("1.0a", "1.0b"), ("1.0", "1.0.1"),
                             ("6.8.0-1008.8", "6.8.0-1009.9"), ("1:9.0", "2:1.0"), ("1:9.0", "2:1.0:1"),
                             ("2:1.0:1", "2:1.0:2")]:
            with self.subTest(older=older, newer=newer):
                self.assertLess(build.deb_cmp(older, newer), 0)
                self.assertGreater(build.deb_cmp(newer, older), 0)
        self.assertEqual(build.deb_cmp("0:1.0-1", "1.0-1"), 0)


INSTALLED = ["6.8.0-1008", "6.8.0-1069", "7.0.0-1018"]       # scan-host.sh's dpkg-query of linux-image-[0-9]*


def bundle_tar(kernel, os_report, installed=(), os_release='ID=ubuntu\nVERSION_ID="24.04"\n',
               collected="2026-12-04T10:00:00+09:00"):
    """what scripts/scan-host.sh sends kiz server for ./kiz scan web01 (the OS part only)"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in (("meta.json", json.dumps({"source": "web01", "group": "サーバ", "kernel": kernel,
                                                      "kernels_installed": list(installed),
                                                      "collected": collected})),
                           ("os-release", os_release),
                           ("trivy/os.json", json.dumps(os_report))):
            b = data.encode()
            info = tarfile.TarInfo(name)
            info.size = len(b)
            tar.addfile(info, io.BytesIO(b))
    return buf.getvalue()


class PcScanTest(unittest.TestCase):
    """./kiz scan web01 from a PC: kiz server's kiz-core stores what scan-host.sh sent (python -m kiz_core ingest-host)"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "state"

    def ingest(self, kernel, os_report, **bundle):
        env = {**os.environ, "PYTHONPATH": str(CORE), "KIZ_STATE_DIR": str(self.state),
               "KIZ_CONFIG": str(Path(self.tmp.name) / "no-kiz.toml"), "TEAMS_SEC_URL": "",
               "https_proxy": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}   # no endoflife.date
        r = subprocess.run([sys.executable, "-m", "kiz_core", "ingest-host"], input=bundle_tar(kernel, os_report, **bundle),
                           env=env, capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        return json.loads((self.state / "findings/web01.json").read_text())

    def test_a_pc_scan_shows_the_running_kernel_s_cards(self):
        stored = self.ingest("6.8.0-1008-aws", report(NO_7_0))
        kernel = {f["key"]: f for f in stored["findings"] if f["key"].startswith("vuln|kernel")}
        self.assertEqual(set(kernel), {"vuln|kernel", "vuln|kernel|reboot"})
        self.assertEqual(cves(kernel["vuln|kernel"]), BY_1070)
        # the words the user chose (2026-12-05)
        self.assertEqual(kernel["vuln|kernel"]["steps"][0]["text"], "カーネルをアップデートしてください")
        self.assertEqual({c["verify"] for c in kernel.values()}, {"再起動後、kiz の報告を確認してください"})
        stored = self.ingest("6.8.0-1008-aws", report())
        kernel = {f["key"]: f for f in stored["findings"] if f["key"].startswith("vuln|kernel")}
        self.assertEqual(set(kernel), {"vuln|kernel|newer"})
        self.assertEqual(cves(kernel["vuln|kernel|newer"]), BY_1069 | BY_1070)
        self.assertEqual(stored["assets"][0]["kernelAt"], "2026-12-04T10:00:00+09:00")   # when it judged the kernel

    def test_a_pc_scan_that_cannot_tell_the_running_kernel_keeps_the_kernel_cards_and_says_why(self):
        self.ingest("6.8.0-1008-aws", report())
        stored = self.ingest("6.18.0-built-here", report(), collected="2026-12-05T10:00:00+09:00")
        self.assertEqual({f["key"] for f in stored["findings"] if f["key"].startswith("vuln|kernel")}, {"vuln|kernel|newer"})
        self.assertIn(build.KERNEL_UNKNOWN, stored["assets"][0]["info"]["カーネル"])
        # the kept cards' judgement: what the dashboard compares with the kiz agent's
        self.assertEqual(stored["assets"][0]["kernelAt"], "2026-12-04T10:00:00+09:00")
        # the next scan that can tell judges again: the words go, the cards are the new judgement's
        stored = self.ingest("6.8.0-1069-aws", report(NO_7_0))
        self.assertEqual({f["key"] for f in stored["findings"] if f["key"].startswith("vuln|kernel")}, {"vuln|kernel"})
        self.assertNotIn("判定していません", stored["assets"][0]["info"]["カーネル"])

    def test_a_pc_scan_shows_the_restart_card_of_a_newer_kernel_installed_beside_the_kernel_s_cards(self):
        stored = self.ingest("6.8.0-1008-aws", report(), installed=INSTALLED)
        cards = {f["key"]: f for f in stored["findings"]}
        self.assertEqual(sorted(k for k in cards if "kernel" in k), ["reboot|kernel", "vuln|kernel|newer"])
        self.assertIn("7.0.0-1018", stored["assets"][0]["info"]["カーネル"])
        # the old card knows a newer kernel is installed, not whether it fixes anything: the vuln cards say that
        old = cards["reboot|kernel"]
        self.assertNotIn("修正版", old["cause"] + old["causeMany"])
        restart, _ = kernel_cards(report(NO_7_0), "6.8.0-1008-aws")
        self.assertNotEqual(old["causeMany"], restart["vuln|kernel|reboot"]["causeMany"])

    def test_a_pc_scan_puts_a_cve_on_the_install_card_when_the_newer_line_installed_is_no_answer(self):
        named_on_7_0 = with_vulns(report(), {"PkgName": "linux-modules-7.0.0-1018-aws", "VulnerabilityID": "CVE-2026-63825",
                                             "InstalledVersion": "7.0.0-1018.19~24.04.1",
                                             "FixedVersion": "7.0.0-1020.21~24.04.1"})
        generic = renamed(renamed(report(), "linux-image-7.0.0-1018-aws", "linux-image-7.0.0-1018-generic"),
                          "linux-modules-7.0.0-1018-aws", "linux-modules-7.0.0-1018-generic")
        on_7_0_fixed_by_1069 = with_vulns(report(), {"PkgName": "linux-modules-7.0.0-1018-aws",
                                                     "VulnerabilityID": "CVE-2024-26952",
                                                     "InstalledVersion": "7.0.0-1018.19~24.04.1",
                                                     "FixedVersion": "7.0.0-1020.21~24.04.1"})
        other_flavour_1069 = renamed(renamed(report(NO_7_0), "linux-image-6.8.0-1069-aws", "linux-image-6.8.0-1069-aws-64k"),
                                     "linux-modules-6.8.0-1069-aws", "linux-modules-6.8.0-1069-aws-64k")
        bad_meta = report(NO_7_0)
        for name in ("linux-aws;touch /tmp/x", "a"):
            bad_meta["Results"][0]["Packages"].append({"Name": name, "SrcName": "linux-meta-aws", "Version": "6.8.0.1069.70"})
        for case, r, install in [("Trivy names it on 7.0 too", named_on_7_0, {"CVE-2026-63825"}),
                                 ("7.0 of another flavour", generic, BY_1070),
                                 ("7.0, which boots next, has a CVE 1069 fixes", on_7_0_fixed_by_1069, {"CVE-2024-26952"}),
                                 ("1069 of another flavour", other_flavour_1069, BY_1069 | BY_1070),
                                 ("a meta package named like a command", bad_meta, BY_1070)]:
            with self.subTest(case=case):
                stored = self.ingest("6.8.0-1008-aws", r)
                kernel = {f["key"]: f for f in stored["findings"] if f["key"].startswith("vuln|kernel")}
                self.assertEqual(cves(kernel["vuln|kernel"]), install)
                if case == "Trivy names it on 7.0 too":    # the fix the meta packages bring: 7.0's
                    self.assertIn("linux-aws-7.0 7.0.0-1020.21~24.04.1 以上", kernel["vuln|kernel"]["cause"])
                self.assertRegex(kernel["vuln|kernel"]["steps"][0]["cmd"],
                                 r"^sudo apt-get update && sudo apt-get install --only-upgrade --no-remove"
                                 r"( linux-[a-z0-9][a-z0-9+.-]*)+$")

    def test_a_pc_scan_judges_an_untidy_report_by_the_later_fix_and_skips_what_it_cannot_read(self):
        r = with_vulns(report(), {"PkgName": "linux-tools-6.8.0-1008-aws", "VulnerabilityID": "CVE-2024-26952",
                                  "FixedVersion": "6.8.0-1075.1", "Severity": "HIGH"},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": None},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0004", "FixedVersion": 6},
                       {"PkgName": ["linux-modules-6.8.0-1008-aws"], "VulnerabilityID": "CVE-2099-0006"},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0007", "Severity": ["HIGH"]},
                       {"PkgName": "linux-modules-6.8.0-1008-aws", "VulnerabilityID": "CVE-2099-0008",
                        "FixedVersion": "6.8.0-1080.1", "Title": 42, "CVSS": {}},
                       {"PkgName": "bash", "VulnerabilityID": "CVE-2099-0009", "InstalledVersion": ["5.2.21-2ubuntu4"],
                        "FixedVersion": "5.2.21-2ubuntu5"},
                       {"PkgName": "bash", "VulnerabilityID": "CVE-2099-0010", "InstalledVersion": "5.2.21-2ubuntu4",
                        "FixedVersion": "5.2.21-2ubuntu5", "Title": 42},
                       {"PkgName": "linux-libc-dev", "VulnerabilityID": "CVE-2099-0005",
                        "InstalledVersion": "6.8.0-151.151", "FixedVersion": "6.8.0-152.152"})
        stored = self.ingest("6.8.0-1008-aws", r)
        cards = {f["key"]: f for f in stored["findings"]}
        self.assertEqual(set(k for k in cards if "kernel" in k), {"vuln|kernel|newer"})
        newer = cards["vuln|kernel|newer"]
        self.assertEqual(cves(newer), BY_1069 | BY_1070 | {"CVE-2099-0008"})
        # 26952 is named twice: CRITICAL, and HIGH with the later fix
        [line] = [e for e in newer["evidence"] if e.startswith("CVE-2024-26952")]
        self.assertIn("CRITICAL", line)
        self.assertNotIn("vuln|ubuntu|linux-libc-dev", cards)

    def test_a_pc_scan_of_debian_says_its_kernel_is_not_judged(self):
        r = report()
        r["Results"][0]["Type"] = "debian"
        stored = self.ingest("6.1.0-28-amd64", r, os_release='ID=debian\nVERSION_ID="12"\n')
        self.assertIn(build.KERNEL_NOT_UBUNTU, stored["assets"][0]["info"]["カーネル"])
        self.assertEqual([f for f in stored["findings"] if f["key"].startswith("vuln|kernel")], [])

    def test_a_pc_scan_after_the_restart_takes_the_reboot_card_away(self):
        self.ingest("6.8.0-1008-aws", report())
        stored = self.ingest("6.8.0-1069-aws", report())
        self.assertEqual({f["key"] for f in stored["findings"] if f["key"].startswith("vuln|kernel")}, {"vuln|kernel|newer"})
        stored = self.ingest("7.0.0-1018-aws", report())
        self.assertEqual([f["key"] for f in stored["findings"] if f["key"].startswith("vuln|kernel")], [])


if __name__ == "__main__":
    unittest.main()

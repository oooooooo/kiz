"""What a user's PC shows of ./kiz scan and ./kiz remove once kiz server has the scan: python -m kiz_core ingest-host,
ingest-aws and forget (scripts/ hand their words and exit status to the user as they are)."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from kiz_core import __main__ as cli
from kiz_core import findings
from kiz_core.findings import publish

AT = "2026-12-26T09:00:00+09:00"
CONF = ('[general]\ntimezone = "America/New_York"\n[notify.channels.hook]\ntype = "webhook"\n'
        'url = "https://hook.invalid/h"\n[[notify.routes]]\nseverity = ["critical", "high"]\nto = ["hook"]\n')
OLD_LAMBDA = {"regions": ["us-east-1"], "lambda": [{"name": "old-job", "runtime": "nodejs12.x", "region": "us-east-1"}]}


class Pipe(io.BytesIO):
    """stdin as docker exec gives it: a pipe, which cannot go back"""

    def seekable(self):
        return False

    def seek(self, *a):
        raise io.UnsupportedOperation("a pipe")

    tell = seek


class KizServer(unittest.TestCase):
    """kiz server's kiz-core with a folder of its own; endoflife.date answers only for `eol`."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.found = self.state / "findings"
        self.found.mkdir()
        self.conf = self.state / "kiz.toml"
        self.conf.write_text(CONF, encoding="utf-8")
        self.sent: list[dict] = []   # what the channel got
        self.eol: dict[str, list] = {}
        from kiz_core.findings import eol
        for p in (mock.patch.object(urllib.request, "urlopen", self.urlopen),
                  mock.patch.object(findings, "FINDINGS_DIR", self.found),
                  mock.patch.object(eol.EolDB, "product", lambda db, name: self.eol.get(name, [])),
                  mock.patch.dict(publish._LIVE, clear=True), mock.patch.object(publish, "_RESUME", [])):
            p.start()
            self.addCleanup(p.stop)

    def urlopen(self, req, timeout=None):
        if req.full_url != "https://hook.invalid/h":
            raise urllib.error.URLError("offline")
        self.sent.append(json.loads(req.data))
        answer = mock.MagicMock(status=200)
        answer.__enter__.return_value = answer
        return answer

    def kiz(self, *args: str, stdin: bytes = b"") -> tuple[int, str, str]:
        """(exit status, stdout, stderr) of kiz-core's command on kiz server"""
        out, err = io.StringIO(), io.StringIO()
        given = io.TextIOWrapper(Pipe(stdin), encoding="utf-8")
        with mock.patch("sys.stdin", given), mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            rc = cli.main(["--config", str(self.conf), *args])
        return rc, out.getvalue(), err.getvalue()

    def files(self) -> list[str]:
        return sorted(p.name for p in self.found.iterdir() if p.suffix != ".lock")

    def stored(self, name: str) -> dict:
        return json.loads((self.found / f"{name}.json").read_text())


def bundle(source: str = "app01", files: dict[str, str] | None = None, **meta) -> bytes:
    """What scripts/scan-host.sh sends of a server"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, text in {"meta.json": json.dumps({"source": source, "group": "サーバ", "collected": AT, **meta}),
                           **(files or {})}.items():
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            tar.addfile(info, io.BytesIO(text.encode()))
    return buf.getvalue()


CANNOT_RECORD = ("kiz: kiz server could not record which alerts of {source} are still owed (the disk is full), so {did}: "
                 "changing its results now could send an alert twice or never. Check that kiz server's disk has room "
                 "and works, then run it again\n")


class ScanTest(KizServer):
    def test_a_server_scan_says_what_it_stored_and_where(self):
        self.eol = {"ubuntu": [{"cycle": "18.04", "eol": "2023-05-31", "lts": True}]}
        rc, out, err = self.kiz("ingest-host", stdin=bundle(files={
            "os-release": 'ID=ubuntu\nVERSION_ID="18.04"\nPRETTY_NAME="Ubuntu 18.04.6 LTS"\n'}))
        self.assertEqual((rc, err), (0, ""))
        # Ubuntu 18.04 is past its end: one card, one date checked
        self.assertEqual(json.loads(out), {"source": "app01", "findings": 1, "eol_checked": 1, "notified": {"hook": "ok"},
                                           "saved": str(self.found / "app01.json")})
        self.assertEqual([f["key"] for f in self.stored("app01")["findings"]], ["eol|ubuntu|18.04"])

    def test_an_aws_scan_says_what_it_stored_and_where(self):
        inventory = {"regions": ["us-east-1"],
                     "lambda": [{"name": "old-job", "runtime": "nodejs12.x", "region": "us-east-1"},
                                {"name": "image-job", "region": "us-east-1"}]}
        for args, group in (((), "AWS prod: Lambda"), (("--group", "本番"), "本番: Lambda")):
            with self.subTest(args=args):
                rc, out, err = self.kiz("ingest-aws", "--source", "prod", *args, stdin=json.dumps(inventory).encode())
                self.assertEqual((rc, err), (0, ""))
                self.assertEqual(json.loads(out), {"source": "prod", "assets": 2, "findings": 1, "notified": {"hook": "ok"},
                                                   "saved": str(self.found / "prod.json")})
                self.assertEqual({a["group"] for a in self.stored("prod")["assets"]}, {group})
                (self.found / "prod.json").unlink()

    def test_the_same_scan_again_tells_nothing_new(self):
        # an alert at each scan would teach the user to look away
        for args, stdin in ((("ingest-aws", "--source", "prod"), json.dumps(OLD_LAMBDA).encode()),
                            (("ingest-host",), bundle(kernel="5.15.0-100-generic", kernels_installed=["5.15.0-101"]))):
            with self.subTest(args=args):
                self.assertEqual([json.loads(self.kiz(*args, stdin=stdin)[1])["notified"] for _ in range(2)],
                                 [{"hook": "ok"}, {}])
                self.assertEqual(len(self.sent), 1)
                self.sent.clear()

    def test_an_aws_scan_shows_when_a_server_was_started_in_kiz_server_s_time_zone(self):
        inventory = {"regions": ["us-east-1"], "ec2": [{"name": "web", "id": "i-1", "region": "us-east-1",
                                                        "launched": "2026-12-26T00:30:00+00:00"}]}
        rc, _, err = self.kiz("ingest-aws", "--source", "prod", stdin=json.dumps(inventory).encode())
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(self.stored("prod")["assets"][0]["info"]["最終起動"], "2026-12-25 19:30")

    def test_a_server_s_disk_use_of_the_earlier_scans_is_kept_for_the_trend(self):
        for day, used in enumerate((50.0, 60.0, 70.0)):
            self.assertEqual(self.kiz("ingest-host", stdin=bundle(
                usage={"at": 1798243200 + day * 86400, "values": {"ディスク /": used}}))[0], 0)
        [trend] = self.stored("app01")["trends"]
        self.assertEqual((trend["metric"], trend["now"], trend["delta"], trend["rising"]), ("ディスク /", 70.0, 20.0, True))

    def test_while_kiz_toml_cannot_be_read_the_scan_says_whether_its_alert_is_sent_later(self):
        self.conf.write_text("[notify\n", encoding="utf-8")
        skipped = "notification skipped: kiz.toml could not be read (ConfigError; fix config/kiz.toml on kiz server)"
        for can_write, later in ((True, "; kiz-core sends it within 5 minutes"), (False, "")):
            with self.subTest(can_write=can_write):
                full = mock.patch.object(publish, "_save_unsent", side_effect=OSError(28, "No space left on device"))
                with contextlib.nullcontext() if can_write else full:
                    rc, out, err = self.kiz("ingest-aws", "--source", "prod", stdin=json.dumps(OLD_LAMBDA).encode())
                self.assertEqual((rc, json.loads(out)["notified"], err), (0, {}, f"{skipped}{later}\n"))
                self.assertEqual(self.sent, [])
                (self.found / "prod.json").unlink()
                shutil.rmtree(self.state / "scan-unsent", ignore_errors=True)

    def test_a_scan_named_like_kiz_server_s_own_results_is_refused_with_how_to_rename_it(self):
        for own in ("wazuh-sca", "kiz-agent", "kiz-agent-apps", "kiz-agent-os", "kiz-metrics", "kiz-otel"):
            (self.found / f"{own}.json").write_text("kiz-core's own")
            for args, stdin, rename in (
                    (("ingest-host",), bundle(own), "Give the server another name in ~/.ssh/config on your PC (Host)"),
                    (("ingest-aws", "--source", own), b"{}",
                     "Give the AWS profile another name in ~/.aws/config on your PC")):
                with self.subTest(args=args, own=own):
                    rc, out, err = self.kiz(*args, stdin=stdin)
                    self.assertEqual((rc, out), (1, ""))
                    self.assertEqual(err, f"kiz: this cannot be scanned under the name {own}: kiz server keeps its own "
                                          f"results ({own}) in that file. {rename}, then scan it again\n")
                    self.assertEqual((self.found / f"{own}.json").read_text(), "kiz-core's own")

    def test_a_scan_over_results_kiz_server_cannot_read_stores_nothing_and_gives_the_command_that_starts_over(self):
        for args, stdin, name, file, start_over in (
                (("ingest-host",), bundle("app01"), "app01", "app01.json", "./kiz remove app01 /"),
                (("ingest-host",), bundle("kiz server"), "kiz server", "kiz_server.json", "./kiz remove kiz-server /"),
                (("ingest-aws", "--source", "prod"), b'{"regions": ["us-east-1"]}', "prod", "prod.json",
                 "./kiz remove --aws prod all")):
            with self.subTest(name=name):
                (self.found / file).write_text("{broken")
                rc, out, err = self.kiz(*args, stdin=stdin)
                self.assertEqual((rc, out), (1, ""))
                self.assertRegex(err, rf"^kiz: kiz server's stored results of {name} could not be read \(.*(?i:json|expect|property).*\), so nothing "
                                      r"was stored: storing this scan over them would drop everything it did not read\. ")
                self.assertTrue(err.endswith(f"run this on your PC, then scan again:\n  {start_over}\n"), err)
                self.assertEqual((self.found / file).read_text(), "{broken")

    def test_a_scan_kiz_server_cannot_keep_the_alerts_of_is_not_stored_and_says_why(self):
        for args, stdin, name in ((("ingest-host",), bundle("app01"), "app01"),
                                  (("ingest-aws", "--source", "prod"), b'{"regions": ["us-east-1"]}', "prod")):
            with self.subTest(name=name), \
                    mock.patch.object(publish, "settle", side_effect=publish.Unsettled("the disk is full")):
                rc, out, err = self.kiz(*args, stdin=stdin)
                self.assertEqual((rc, out), (1, ""))
                self.assertEqual(err, CANNOT_RECORD.format(source=name, did="this scan was not stored"))
                self.assertEqual(self.files(), [])


class ServeCommandTest(KizServer):
    def test_kiz_core_runs_with_the_kiz_toml_and_the_zabbix_it_was_given(self):
        from kiz_core import serve
        with mock.patch.object(serve, "serve") as run, mock.patch.object(cli, "ZABBIX_URL", "http://this-zabbix.invalid"):
            self.assertEqual(self.kiz("serve"), (0, "", ""))
        [(config, zabbix, path)] = [c.args for c in run.call_args_list]
        self.assertEqual((config.timezone, list(config.channels)), ("America/New_York", ["hook"]))
        self.assertEqual((zabbix, path), ("http://this-zabbix.invalid", str(self.conf)))


def secret(app: str) -> dict:
    return {"id": f"secret-{app}", "kind": "secret", "level": "high", "app": app, "key": "secret|jwt"}


class RemoveTest(KizServer):
    def keep(self, source: str = "app01", apps: tuple[str, ...] = (), **more) -> None:
        findings.save({"source": source, "collected": AT, "findings": [], "inventory": [],
                       "assets": [{"name": source, "info": {"アプリ": [{"dir": a} for a in apps]}}], **more}, self.found)

    def test_it_says_what_it_removed(self):
        self.keep(apps=("/srv/a", "/srv/a/sub", "/srv/b"), findings=[secret("/srv/a"), secret("/srv/b")])
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/a", "--secrets"),
                         (0, "removed from kiz server (app01): the secret values found in /srv/a\n", ""))
        self.assertEqual([f["app"] for f in self.stored("app01")["findings"]], ["/srv/b"])
        # a trailing slash is the same folder
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/a/"),
                         (0, "removed from kiz server (app01): /srv/a, /srv/a/sub\n", ""))
        self.assertEqual(self.stored("app01")["assets"][0]["info"]["アプリ"], [{"dir": "/srv/b"}])
        self.keep(apps=("/srv/X", "/srv/b"))
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/X")[1], "removed from kiz server (app01): /srv/X\n")
        self.keep("prod", assets=[{"name": "f", "region": "us-east-1"}])
        self.assertEqual(self.kiz("forget", "prod", "--region", "us-east-1"),
                         (0, "removed from kiz server (prod): us-east-1\n", ""))
        self.assertEqual(self.stored("prod")["assets"], [])

    def test_a_folder_or_a_region_it_does_not_have_lists_the_ones_it_has(self):
        self.keep(apps=("/srv/b", "/srv/a"), findings=[
            secret("/srv/b"), {**secret("/srv/b"), "id": "another"}, secret("/srv/a"),
            {**secret("/srv/c"), "kind": "vuln"}, {"id": "os", "kind": "secret", "level": "high", "key": "k"}])
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/x"),
                         (1, "", "kiz remove: app01 has no apps under /srv/x. Its apps:\n  /srv/a\n  /srv/b\n"))
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/x", "--secrets"),
                         (1, "", "kiz remove: app01 has no secret values under /srv/x. Its apps with secret values:"
                                 "\n  /srv/a\n  /srv/b\n"))
        self.keep("prod", regions={"us-west-2": AT, "eu-west-1": AT}, assets=[
            {"name": "f", "region": "us-east-1"}, {"name": "g", "region": "us-west-2"}, {"name": "no region"}])
        self.assertEqual(self.kiz("forget", "prod", "--region", "ap-northeast-1"),
                         (1, "", "kiz remove: prod has no regions under ap-northeast-1. Its regions:"
                                 "\n  eu-west-1\n  us-east-1\n  us-west-2\n"))
        # results of only one kind: none is lost by looking for the other
        self.keep("dev", assets=[{"name": "f", "region": "us-east-1"}])
        self.assertIn("Its regions:\n  us-east-1\n", self.kiz("forget", "dev", "--region", "eu-west-1")[2])
        self.keep("old", assets=[], regions={"us-east-1": AT})
        self.assertIn("Its regions:\n  us-east-1\n", self.kiz("forget", "old", "--region", "eu-west-1")[2])

    def test_a_target_with_none_to_remove_says_so(self):
        self.keep()
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/x"),
                         (1, "", "kiz remove: app01 has no apps on kiz server\n"))
        self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/x", "--secrets"),
                         (1, "", "kiz remove: app01 has no secret values under /srv/x.\n"))
        self.assertEqual(self.kiz("forget", "nobody", "--folder", "/srv/x"),
                         (1, "", "kiz remove: kiz server has no results of nobody\n"))

    def test_a_wrong_use_is_refused_and_nothing_is_removed(self):
        self.keep(apps=("/srv/a",), findings=[secret("/srv/a")])
        before = self.stored("app01")
        self.assertEqual(self.kiz("forget", "app01", "--region", "all", "--secrets"),
                         (2, "", "kiz remove: --secrets goes with a folder (./kiz remove <target> <folder> --secrets)\n"))
        self.assertEqual(self.kiz("forget", "app01", "--folder", "srv/a"),
                         (2, "", "kiz remove: srv/a is not a full path (it starts with /, as ./kiz scan shows it)\n"))
        self.assertEqual(self.stored("app01"), before)

    def test_all_of_a_target_whose_results_cannot_be_read_puts_them_aside(self):
        for args in (("app01", "--folder", "/"), ("app01", "--folder", "//"), ("app01", "--region", "all")):
            with self.subTest(args=args):
                for old in self.found.iterdir():
                    old.unlink()
                (self.found / "app01.json").write_text("{broken")
                self.assertEqual(self.kiz("forget", *args),
                                 (0, "kiz server could not read the stored results of app01: they were put aside. "
                                     "The next scan of app01 starts over.\n", ""))
                [aside] = self.files()
                self.assertTrue(aside.startswith("app01.json.broken-"), aside)

    def test_part_of_a_target_whose_results_cannot_be_read_is_refused_with_the_command_that_starts_over(self):
        for args, start_over in ((("--folder", "/srv/a"), "./kiz remove app01 /"),
                                 (("--region", "us-east-1"), "./kiz remove --aws app01 all")):
            with self.subTest(args=args):
                (self.found / "app01.json").write_text("{broken")
                rc, out, err = self.kiz("forget", "app01", *args)
                self.assertEqual((rc, out), (1, ""))
                self.assertRegex(err, r"could not be read \(.*(?i:json|expect|property).*\), so nothing was removed")
                self.assertIn("), so nothing was removed: kiz server cannot tell which of its results are which. ", err)
                self.assertTrue(err.endswith(f"\n  {start_over}\n"), err)
                self.assertEqual((self.found / "app01.json").read_text(), "{broken")

    def test_a_target_kiz_server_cannot_keep_the_alerts_of_is_left_as_it_was(self):
        self.keep(apps=("/srv/a",))
        before = self.stored("app01")
        with mock.patch.object(publish, "settle", side_effect=publish.Unsettled("the disk is full")):
            self.assertEqual(self.kiz("forget", "app01", "--folder", "/srv/a"),
                             (1, "", CANNOT_RECORD.format(source="app01", did="nothing was removed")))
        self.assertEqual(self.stored("app01"), before)


if __name__ == "__main__":
    unittest.main()

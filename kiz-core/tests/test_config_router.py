import tomllib
import unittest
from pathlib import Path

from kiz_core import router
from kiz_core.config import ConfigError, parse
from kiz_core.events import Event

ENV = {"TEAMS": "https://example.invalid/teams", "PD": "pd-key", "SLACK": "https://example.invalid/slack"}

BASE = {
    "general": {"site_name": "t"},
    "notify": {
        "channels": {
            "teams-sec": {"type": "teams_workflow", "url": "${TEAMS}"},
            "pager": {"type": "pagerduty", "routing_key": "${PD}"},
            "slack-ops": {"type": "slack", "url": "${SLACK}"},
        },
        "routes": [
            {"severity": ["critical"], "to": ["teams-sec", "pager"]},
            {"severity": "high", "to": "teams-sec"},
            {"category": ["heartbeat"], "to": ["teams-sec", "slack-ops"]},
        ],
    },
}


def with_notify(**changes):
    raw = {"general": BASE["general"], "notify": {**BASE["notify"], **changes}}
    return raw


class ConfigTest(unittest.TestCase):
    def test_example_file_is_valid(self):
        example = Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml"
        cfg = parse(tomllib.loads(example.read_text()), {"TEAMS_SEC_URL": "https://x.invalid"})
        self.assertIn("teams-sec", cfg.channels)

    def test_env_expansion(self):
        cfg = parse(BASE, ENV)
        self.assertEqual(cfg.channels["teams-sec"].cfg["url"], ENV["TEAMS"])

    def test_missing_env_var(self):
        with self.assertRaisesRegex(ConfigError, "TEAMS is not set"):
            parse(BASE, {"PD": "x", "SLACK": "y"})

    def test_empty_env_var_means_the_channel_is_not_set_up_yet(self):
        # ./kiz install writes TEAMS_SEC_URL= (empty) when the user skips notifications
        cfg = parse(BASE, {**ENV, "TEAMS": ""})
        self.assertNotIn("teams-sec", cfg.channels)
        self.assertEqual(cfg.not_set_up, ["teams-sec"])
        self.assertEqual([r.to for r in cfg.routes], [["pager"], ["slack-ops"]])

    def test_no_channel_set_up_yet_is_valid(self):
        example = Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml"
        cfg = parse(tomllib.loads(example.read_text()), {"TEAMS_SEC_URL": ""})
        self.assertEqual((cfg.channels, cfg.routes, cfg.not_set_up), ({}, [], ["teams-sec"]))

    def test_a_time_zone_that_does_not_exist_is_refused_here_not_at_start(self):
        # check-config passing must mean kiz-core starts (serve.py uses both values)
        with self.assertRaisesRegex(ConfigError, "general.timezone"):
            parse({**BASE, "general": {"timezone": "Nowhere/City"}}, ENV)

    def test_a_heartbeat_time_that_does_not_exist_is_refused(self):
        for bad in ("25:00", "9am", "09:60", ""):
            with self.subTest(bad=bad), self.assertRaisesRegex(ConfigError, "general.heartbeat_time"):
                parse({**BASE, "general": {"heartbeat_time": bad}}, ENV)

    def test_valid_time_zone_and_heartbeat_time(self):
        cfg = parse({**BASE, "general": {"timezone": "Asia/Tokyo", "heartbeat_time": "9:05"}}, ENV)
        self.assertEqual((cfg.timezone, cfg.heartbeat_time), ("Asia/Tokyo", "9:05"))

    def test_unknown_channel_type(self):
        raw = with_notify(channels={"x": {"type": "carrier-pigeon"}})
        with self.assertRaisesRegex(ConfigError, "unknown type"):
            parse(raw, ENV)

    def test_a_channel_type_of_another_shape_is_said_not_raised(self):
        """type = [] (found by ./dev fuzz, 2026-12-18: TypeError, not the message that says which line is wrong)."""
        for t in ([], {}, 3):
            with self.subTest(type=t):
                with self.assertRaisesRegex(ConfigError, r"notify\.channels\.x: unknown type"):
                    parse(with_notify(channels={"x": {"type": t}}), ENV)

    def test_tables_and_lists_of_another_shape_are_said_not_raised(self):
        """A value where kiz.toml needs a table or a list (found by ./dev fuzz, 2026-12-18: a channel written as
        a list raised AttributeError): a ConfigError that names the place."""
        cases = [({**BASE, "general": ["x"]}, "general"), ({**BASE, "notify": "x"}, "notify"),
                 (with_notify(channels=["x"]), "notify.channels"),
                 (with_notify(channels={"x": ["teams_workflow"]}), "notify.channels.x"),
                 (with_notify(routes={"a": 1}), "notify.routes"), (with_notify(routes=["x"]), r"notify.routes\[0\]"),
                 ({**BASE, "general": {"lang": ["ja"]}}, "general.lang"),
                 ({**BASE, "general": {"lang": {"ja": 1}}}, "general.lang"),
                 ({**BASE, "general": {"timezone": ["UTC"]}}, "general.timezone"),
                 ({**BASE, "general": {"site_name": ["x"]}}, "general.site_name")]
        for raw, where in cases:
            with self.subTest(where=where):
                with self.assertRaisesRegex(ConfigError, f"^{where}"):
                    parse(raw, ENV)

    def test_a_wrong_value_is_not_repeated_in_the_message(self):
        """It may be a secret (a webhook URL pasted where a table goes, or ${TEAMS} put in type): the review of
        2026-12-18. The message names the place and the shape only."""
        secret = "https://example.invalid/workflows/abc?sig=SECRET123"
        for raw in ({**BASE, "notify": {**BASE["notify"], "channels": {"x": secret}}},
                    with_notify(channels={"x": {"type": "${TEAMS}"}}),
                    {**BASE, "general": {"site_name": [secret]}}, {**BASE, "general": secret},
                    with_notify(routes=[secret])):
            with self.subTest(raw=str(raw)[:80]):
                with self.assertRaises(ConfigError) as e:
                    parse(raw, {**ENV, "TEAMS": secret})
                self.assertNotIn("SECRET123", str(e.exception))

    def test_a_last_newline_is_no_part_of_a_name_or_a_time(self):
        # re's $ matches before a last newline: the review, 2026-12-18
        with self.assertRaisesRegex(ConfigError, "channel names"):
            parse(with_notify(channels={"x\n": {"type": "teams_workflow", "url": "${TEAMS}"}}), ENV)
        with self.assertRaisesRegex(ConfigError, "heartbeat_time"):
            parse({**BASE, "general": {"heartbeat_time": "09:00\n"}}, ENV)

    def test_route_to_unknown_channel(self):
        raw = with_notify(routes=[{"severity": ["high"], "to": ["nope"]}])
        with self.assertRaisesRegex(ConfigError, "unknown channel 'nope'"):
            parse(raw, ENV)

    def test_route_must_filter(self):
        raw = with_notify(routes=[{"to": ["teams-sec"]}])
        with self.assertRaisesRegex(ConfigError, "matches everything"):
            parse(raw, ENV)

    def test_bad_severity(self):
        raw = with_notify(routes=[{"severity": ["urgent"], "to": ["teams-sec"]}])
        with self.assertRaisesRegex(ConfigError, "unknown 'urgent'"):
            parse(raw, ENV)

    def test_missing_required_field(self):
        raw = with_notify(channels={"p": {"type": "pagerduty"}}, routes=[{"severity": ["high"], "to": ["p"]}])
        with self.assertRaisesRegex(ValueError, "missing routing_key"):
            parse(raw, ENV)


class ImageRegistriesTest(unittest.TestCase):
    """[images] registries in config/kiz.toml: registries kiz server may pull a target's images from, besides the
    well-known public ones (findings/docker.py DEFAULT_REGISTRIES)."""

    def test_registries_are_read_and_none_is_the_default(self):
        cfg = parse({**BASE, "images": {"registries": ["Registry.Example.invalid:5000", "10.0.0.5:5000", "10.0.0.5:5000"]}}, ENV)
        self.assertEqual(cfg.image_registries, ["10.0.0.5:5000", "registry.example.invalid:5000"])
        self.assertEqual(parse(BASE, ENV).image_registries, [])
        self.assertEqual(parse({**BASE, "images": {}}, ENV).image_registries, [])

    def test_only_a_registry_name_and_port_is_taken(self):
        # check-config (./kiz update) says so, not the next scan
        for bad in ("x", ["https://registry.example"], ["registry.example/path"], ["-x"], [""], [1], ["a b"],
                    ["registry.example:"], ["registry.example:99999x"], ["*.example"], ["a\nb"], ["[:::1]"], ["registry.example:65536"],
                    ["r" + str(i) for i in range(101)]):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as e:
                    parse({**BASE, "images": {"registries": bad}}, ENV)
                self.assertIn("images.registries", str(e.exception))
        with self.assertRaises(ConfigError):
            parse({**BASE, "images": "x"}, ENV)

    def test_check_config_which_update_runs_refuses_a_bad_one(self):
        import contextlib, io, os, tempfile
        from unittest import mock
        from kiz_core.__main__ import main
        example = (Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml").read_text()
        for value, ok in (('["registry.example.invalid:5000"]', True), ('["registry.example.invalid:65536"]', False),
                          ('["https://registry.example.invalid"]', False), ('"registry.example.invalid"', False)):
            with self.subTest(value), tempfile.TemporaryDirectory() as d:
                cfg = Path(d) / "kiz.toml"
                cfg.write_text(example.replace("[images]\nregistries = []", f"[images]\nregistries = {value}"))
                err = io.StringIO()
                with mock.patch.dict(os.environ, {"TEAMS_SEC_URL": ""}), contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(err):
                    self.assertEqual(main(["--config", str(cfg), "check-config"]), 0 if ok else 1, err.getvalue())
                if not ok:
                    self.assertIn("images.registries", err.getvalue())

    def test_the_example_says_how_to_allow_one(self):
        example = (Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml").read_text()
        self.assertIn("[images]", example)
        self.assertEqual(parse(tomllib.loads(example), {"TEAMS_SEC_URL": ""}).image_registries, [])


class SecretsSkipTest(unittest.TestCase):
    """[secrets] skip in config/kiz.toml: file names kiz does not look in for secret values (besides .env), on every
    server whose line is run again and in ./kiz scan kiz-server."""

    def test_names_are_read_and_none_is_the_default(self):
        # sorted: the same names in another order are the same list (each server's agent reports its list's hash)
        self.assertEqual(parse({**BASE, "secrets": {"skip": ["master.key", ".env.prd", ".env.prd"]}}, ENV).secrets_skip,
                         [".env.prd", "master.key"])
        self.assertEqual(parse(BASE, ENV).secrets_skip, [])
        self.assertEqual(parse({**BASE, "secrets": {}}, ENV).secrets_skip, [])

    def test_a_secrets_that_is_no_table_is_said_not_a_traceback(self):
        for bad in ("x", [], 1):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as e:
                    parse({**BASE, "secrets": bad}, ENV)
                self.assertIn("secrets", str(e.exception))

    def test_only_plain_file_names_are_taken(self):
        # a name goes into a regular expression, a find(1) test and the line run as root: no path, no pattern
        for bad in (["a/b"], [".."], ["."], ["*.key"], [""], [1], "x.key", ["a.key\n"], ["x" * 129], ["a b"], ["a\nb"],
                    ["a" + str(i) for i in range(101)]):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError) as e:
                    parse({**BASE, "secrets": {"skip": bad}}, ENV)
                self.assertIn("secrets.skip", str(e.exception))

    def test_the_command_prints_one_name_a_line_and_says_the_list_is_whole(self):
        import contextlib, io, os, tempfile
        from unittest import mock
        from kiz_core.__main__ import main
        example = Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml"
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "kiz.toml"
            cfg.write_text(example.read_text().replace("skip = []", 'skip = [".env.prd", "master.key"]'))
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"TEAMS_SEC_URL": ""}), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--config", str(cfg), "secrets-skip"]), 0)
        self.assertEqual(out.getvalue(), ".env.prd\nmaster.key\nsecrets-skip: complete\n")

    def test_the_example_says_where_it_applies(self):
        text = (Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml").read_text()
        self.assertIn("[secrets]\n", text)
        self.assertIn("skip = []", text)


class RouterTest(unittest.TestCase):
    def setUp(self):
        self.cfg = parse(BASE, ENV)

    def test_critical_goes_to_teams_and_pager(self):
        self.assertEqual(router.targets(self.cfg, Event("critical", "x")), ["teams-sec", "pager"])

    def test_heartbeat_by_category(self):
        e = Event("info", "alive", category="heartbeat")
        self.assertEqual(router.targets(self.cfg, e), ["teams-sec", "slack-ops"])

    def test_no_match(self):
        self.assertEqual(router.targets(self.cfg, Event("warning", "x")), [])

    def test_dispatch_isolates_failures(self):
        sent = []

        def ok(event):
            sent.append(event.title)

        def boom(event):
            raise RuntimeError("down")

        self.cfg.channels["teams-sec"].send = boom
        self.cfg.channels["pager"].send = ok
        result = router.dispatch(self.cfg, Event("critical", "fire"))
        self.assertEqual(result["pager"], "ok")
        self.assertTrue(result["teams-sec"].startswith("error"))
        self.assertEqual(sent, ["fire"])


class SeverityMappingTest(unittest.TestCase):
    """AGENTS.md: critical = Disaster(5); high = High(4) and Average(3); warning = Warning(2).
    The dashboard, the direct path and the Zabbix webhook script must all agree."""

    AGENTS = {5: "critical", 4: "high", 3: "high", 2: "warning"}

    def test_python_mapping(self):
        from kiz_core.events import KIZ_TO_ZABBIX, ZABBIX_TO_KIZ
        for z, kiz in self.AGENTS.items():
            self.assertEqual(ZABBIX_TO_KIZ[z], kiz, z)
            self.assertIn(z, KIZ_TO_ZABBIX[kiz])

    def test_dashboard_mapping(self):
        from kiz_core.dashboard import collect
        for z, kiz in self.AGENTS.items():
            self.assertEqual(collect._level(z), kiz, z)

    def test_zabbix_webhook_script_mapping(self):
        import re
        from kiz_core.notify.base import ZABBIX_JS_PRELUDE
        js = dict(re.findall(r"""['"](\d)['"]: ['"](\w+)['"]""", ZABBIX_JS_PRELUDE.split("KIZ_SEV")[1].split("}")[0]))
        for z, kiz in self.AGENTS.items():
            self.assertEqual(js[str(z)], kiz, z)


class CoreCommandsWithoutChannelsTest(unittest.TestCase):
    """Notifications skipped at install: TEAMS_SEC_URL= is empty in .env."""

    def _run(self, *argv):
        import contextlib
        import io
        import os
        from unittest import mock

        from kiz_core.__main__ import main
        example = Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml"
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"TEAMS_SEC_URL": ""}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--config", str(example), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_check_config_passes_and_says_how_to_turn_notifications_on(self):
        code, out, err = self._run("check-config")
        self.assertEqual(code, 0)
        self.assertIn('"not_set_up": [\n    "teams-sec"', out)
        self.assertIn("./kiz notify set-teams-url", err)

    def test_test_notify_for_a_skipped_channel_says_how_to_turn_it_on(self):
        code, out, err = self._run("test-notify", "--channel", "teams-sec")
        self.assertEqual(code, 3)
        self.assertIn("./kiz notify set-teams-url", err)

    def test_test_notify_for_an_unknown_channel_lists_the_known_ones(self):
        code, out, err = self._run("test-notify", "--channel", "nope")
        self.assertEqual(code, 2)
        self.assertIn("unknown channel 'nope'", err)

    def test_test_notify_fails_and_says_how_to_turn_notifications_on(self):
        code, out, err = self._run("test-notify")
        self.assertNotEqual(code, 0)
        self.assertIn("./kiz notify set-teams-url", err)


if __name__ == "__main__":
    unittest.main()

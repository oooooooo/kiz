"""Properties of kiz-core's readers of what targets, Alertmanager, Cloudflare and the user send."""

import base64
import json
import shlex
import string
import unicodedata
import unittest

from hypothesis import example, given, settings
from hypothesis import strategies as st

from kiz_core.dashboard import collect
from kiz_core import agent_files, config, otlp_gateway, wazuh
from kiz_core.dashboard import access
from kiz_core.notify import slack
from fuzz import fuzz_remote_quote

NAME_CHARS = string.ascii_letters + string.digits + "._-"


class AgentLinesTest(unittest.TestCase):
    """kiz_core.agent_files reads what a target's kiz agent sent: it takes what the agent makes, nothing else."""

    @given(st.binary(min_size=1, max_size=4096))
    def test_base64_the_agent_makes_reads_back_to_the_same_bytes(self, data):
        self.assertEqual(agent_files._b64(base64.b64encode(data).decode()), data)

    @given(st.text(max_size=64))
    def test_any_other_text_is_refused_or_reads_as_its_own_base64(self, text):
        try:
            got = agent_files._b64(text)
        except agent_files.Bad:
            return
        self.assertEqual(base64.b64encode(got).decode(), text)   # only canonical base64 passes

    @given(st.integers(min_value=0, max_value=10 ** 6), st.booleans())
    def test_a_count_reads_the_same_as_a_number_or_as_wazuhs_string(self, n, as_text):
        self.assertEqual(agent_files._int(str(n) if as_text else n, 10 ** 6), n)

    @given(st.one_of(st.integers(min_value=-10 ** 9, max_value=-1), st.integers(min_value=10 ** 6 + 1),
                     st.text(max_size=20).filter(lambda t: not t.isascii() or not t.isdigit() or t.startswith("0") and t != "0"),
                     st.booleans(), st.floats(), st.none()))
    def test_anything_else_is_not_a_count(self, v):
        with self.assertRaises(agent_files.Bad):
            agent_files._int(v, 10 ** 6)

    @given(st.lists(st.text(alphabet=NAME_CHARS + "/. ", min_size=0, max_size=12), min_size=1, max_size=9))
    def test_a_file_the_kiz_agent_may_send_stays_below_its_app(self, parts):
        name = "/".join(parts)
        if agent_files.kind_of(name) is not None:
            self.assertFalse(name.startswith("/"))
            self.assertNotIn("..", name.split("/"))
            self.assertLessEqual(len(name.split("/")), agent_files.DEPTH)


class GatewayNamesTest(unittest.TestCase):
    """kiz_core.otlp_gateway.host_of: the name values are stored under, from a target's certificate."""

    @given(st.lists(st.tuples(st.sampled_from(["DNS", "IP Address", "URI", "email"]), st.text(max_size=40)),
                    max_size=4))
    @example([("DNS", "app01\n")])   # re's $ also matches before a last newline
    def test_a_name_comes_back_only_when_it_is_the_one_dns_name_and_of_kizs_characters(self, san):
        got = otlp_gateway.host_of({"subjectAltName": tuple(san)})
        if got is None:
            return
        self.assertEqual([v for k, v in san if k == "DNS"], [got])
        self.assertTrue(set(got) <= set(NAME_CHARS), repr(got))
        self.assertTrue(2 <= len(got) <= 128)
        self.assertNotIn(got.lower(), otlp_gateway.RESERVED)


    @given(st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._-]{1,127}", fullmatch=True))
    def test_every_name_kiz_gives_comes_back_as_it_is(self, name):
        # the other side: a check that refuses every name would pass the property above
        want = None if name.lower() in otlp_gateway.RESERVED else name
        self.assertEqual(otlp_gateway.host_of({"subjectAltName": (("DNS", name), ("IP Address", "10.0.0.1"))}), want)


class WazuhAlertsTest(unittest.TestCase):
    """kiz_core.wazuh.parse/items_for: every intrusion alert at its level reaches Zabbix, with its level first."""

    alerts = st.fixed_dictionaries({
        "rule": st.fixed_dictionaries({"level": st.integers(min_value=0, max_value=16),
                                       "id": st.one_of(st.text(max_size=8), st.sampled_from(["5712", "5551", "100520"])),
                                       "description": st.text(max_size=60),
                                       "groups": st.lists(st.sampled_from(["syslog", "sshd", "ossec", "syscheck",
                                                                           "kiz_agent", "sca"]), max_size=3)}),
        "agent": st.fixed_dictionaries({"name": st.text(alphabet=NAME_CHARS, min_size=1, max_size=20)}),
        "timestamp": st.datetimes(timezones=st.just(__import__("datetime").timezone.utc)).map(
            lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000+0000"))})

    @given(alerts)
    def test_an_alert_is_told_once_at_its_level_or_not_at_all(self, a):
        items = wazuh.items_for([json.dumps(a)])
        level = a["rule"]["level"]
        told = level >= wazuh.MIN_LEVEL and not (wazuh.NOT_INTRUSION & set(a["rule"]["groups"])) and not (
            a["agent"]["name"] == wazuh.SELF_AGENT and wazuh.SELF_WATCHED_ELSEWHERE & set(a["rule"]["groups"]))
        if not told:
            self.assertEqual(items, [])
            return
        self.assertIn([i["key"] for i in items], ([*wazuh.ALERT_KEYS], [*wazuh.GUESS_KEYS]))
        self.assertEqual(items[0]["value"], str(level))
        self.assertTrue(items[1]["value"].startswith(f"L{level} {a['agent']['name']} "))
        self.assertLessEqual(len(items[1]["value"]), 1000)

    @given(st.text(max_size=300))
    def test_any_line_is_an_alert_or_nothing(self, line):
        got = wazuh.parse(line)
        self.assertTrue(got is None or {"level", "text", "clock", "guess"} == set(got))


class ConfigTest(unittest.TestCase):
    """kiz_core.config: ${VAR} in kiz.toml takes the value .env gives it, or says which one is missing."""

    names = st.text(alphabet=string.ascii_uppercase + "_", min_size=1, max_size=12)

    @given(st.dictionaries(names, st.text(alphabet=string.printable, min_size=1, max_size=20), min_size=1, max_size=4),
           st.text(alphabet=string.ascii_lowercase + ":/.", max_size=20))
    def test_every_variable_is_replaced_by_its_value(self, env, text):
        value = text.join(f"${{{k}}}" for k in env)
        self.assertEqual(config._expand(value, env, "x"), text.join(env.values()))

    @given(names, st.dictionaries(names, st.just("v"), max_size=3))
    def test_a_missing_or_empty_variable_is_said_by_name(self, name, env):
        env = {k: v for k, v in env.items() if k != name}
        for e in (env, {**env, name: ""}):
            with self.assertRaisesRegex(config.ConfigError, f"environment variable {name} is not set"):
                config._expand(f"https://x/${{{name}}}", e, "notify.channels.x.url")


class AccessTokensTest(unittest.TestCase):
    """kiz_core.dashboard.access: the token's parts are base64url without padding (RFC 7515)."""

    @given(st.binary(max_size=512))
    def test_a_part_reads_back_to_its_bytes(self, data):
        self.assertEqual(access._b64(base64.urlsafe_b64encode(data).rstrip(b"=").decode()), data)


class RemoteQuoteTest(unittest.TestCase):
    """scripts/lib/remote-quote.sh: words for a command another machine's shell reads."""

    # any bytes, and the ones a shell or bash itself reads in a special way more often
    WORDS = st.lists(st.one_of(st.sampled_from([b"'", b"\\", b"\t", b"\n", b"$", b"`", b";", b"=", b"\x01", b"\x7f", b"\xff", b"\xe6"]),
                               st.integers(1, 255).map(lambda n: bytes([n]))), max_size=12).map(b"".join)

    @settings(max_examples=60, deadline=None)   # each starts three shells
    @given(WORDS, WORDS)
    def test_any_word_comes_back_from_bash_and_dash_as_it_was(self, a, b):
        fuzz_remote_quote.one(a + b"\0" + b)


class RetryListTest(unittest.TestCase):
    """kiz_core.findings.publish keeps what each channel still owes in a file (/var/lib/kiz/scan-unsent/*.json)."""

    # the keys kiz writes: channels (lowercase letters, digits, "-"), one alert owed to every channel ("*<level>-<n>",
    # and the kiz before's "")
    keys = st.one_of(st.text(alphabet=string.ascii_lowercase + string.digits + "-", min_size=1, max_size=8),
                     st.builds(lambda level, n: f"*{level}-{n:x}", st.sampled_from(["critical", "high"]),
                               st.integers(min_value=0)),
                     st.just(""))
    items = st.lists(st.text(alphabet=NAME_CHARS + " ,", min_size=1, max_size=20), max_size=5)
    lists = st.dictionaries(keys, items, max_size=4)

    @given(st.dictionaries(st.one_of(keys, st.just("#staged")), items, max_size=4), lists)
    def test_joining_two_lists_is_the_union_by_channel_whatever_the_order(self, a, b):
        from kiz_core.findings import publish
        ab, ba = publish._join(a, b), publish._join(b, a)
        self.assertEqual({ch: set(items) for ch, items in ab.items()}, {ch: set(items) for ch, items in ba.items()})
        for ch in set(a) | set(b):
            self.assertEqual(set(ab.get(ch, [])), set(a.get(ch, [])) | set(b.get(ch, [])))
        self.assertTrue(all(len(items) == len(set(items)) and items for items in ab.values()))

    @given(lists, st.one_of(st.none(), st.fixed_dictionaries({
        "before": st.one_of(st.none(), st.lists(st.integers(min_value=0, max_value=2 ** 62), min_size=3, max_size=3)),
        "owed": lists.filter(bool)})))
    def test_a_list_written_reads_back_the_same(self, owes, staged):
        import tempfile
        from pathlib import Path

        from kiz_core.findings import publish
        owes = publish._join(owes)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "web01.json"
            publish._save_unsent(path, owes, staged)
            self.assertEqual(publish._load_unsent(path, "test"), (owes, staged) if owes or staged else ({}, None))


class MergedStepsTest(unittest.TestCase):
    @given(st.lists(st.lists(st.sampled_from("abcd"), max_size=5), min_size=1, max_size=4))
    def test_every_places_steps_are_there_in_its_own_order(self, places):
        """A row of many places lists every command of each, and never one place's deploy before its own fix."""
        places = [[{"text": t, "cmd": f"{i}{t}{n}"} for n, t in enumerate(p)] for i, p in enumerate(places)]
        merged = collect._merge_steps(places)
        for steps in places:
            at = -1
            for s in steps:
                after = [i for i, m in enumerate(merged) if i > at and m["text"] == s["text"] and s["cmd"] in m["cmd"].split("\n")]
                self.assertTrue(after, (s, merged))
                at = after[0]
        self.assertEqual(sorted(c for m in merged for c in m["cmd"].split("\n") if c), sorted(s["cmd"] for p in places for s in p))


class TargetsTextTest(unittest.TestCase):
    """What a target chose (names, alerts) on a card, in a command to copy and in Slack."""

    @given(st.lists(st.tuples(st.sampled_from(["web-01", "web-02", "db-01", "db-02"]), st.integers(0, 30)), max_size=40))
    def test_every_server_with_an_alert_is_in_the_evidence_newest_first(self, sent):
        values = [f"L10 {server} rule {n}: x" for server, n in sent]
        got = collect._newest_of_each(values)
        self.assertEqual({v.split(" ")[1] for v in got}, {v.split(" ")[1] for v in values})
        self.assertEqual(len(got), min(6, len(set(values))))
        self.assertEqual(got, sorted(set(got), key=values.index))

    @given(st.lists(st.text(max_size=20), min_size=1, max_size=5))
    @example(["app\x03\ntouch x\n#", "共有\u3000app"])
    def test_no_command_to_copy_holds_what_a_terminal_acts_on(self, names):
        steps = collect._say_unsafe(collect._copyable([{"text": "t", "cmd": f"cd {shlex.quote(n)}"} for n in names]))
        for name, s in zip(names, steps, strict=True):
            safe = not any(unicodedata.category(c)[0] == "C" for c in name)
            self.assertEqual(s["cmd"], f"cd {shlex.quote(name)}" if safe else "")

    @given(st.text(max_size=60))
    def test_slack_shows_any_text_as_it_is(self, text):
        plain = slack._plain(text)
        self.assertNotRegex(plain, "[<>]")
        self.assertEqual(plain.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"), text)


if __name__ == "__main__":
    unittest.main()

"""Old Wazuh alert files are deleted after a year (docs/decisions.md, 13.)."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from datetime import date
from pathlib import Path

from kiz_core import wazuh_retention as wr


class PruneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def day(self, kind, y, mon, d, exts=(".json.gz", ".json.sum", ".log.gz", ".log.sum")):
        folder = self.root / kind / str(y) / mon
        folder.mkdir(parents=True, exist_ok=True)
        name = "ossec-alerts" if kind == "alerts" else "ossec-archive"
        paths = []
        for ext in exts:
            p = folder / f"{name}-{d:02d}{ext}"
            p.write_text("x")
            paths.append(p)
        return paths

    def test_files_older_than_the_kept_days_are_deleted_and_the_rest_kept(self):
        old = self.day("alerts", 2025, "Nov", 9)       # 367 days before 2026-11-11
        edge = self.day("alerts", 2025, "Nov", 11)     # exactly 365 days: kept
        new = self.day("alerts", 2026, "Nov", 10)
        deleted = wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))
        self.assertEqual(sorted(deleted), sorted(old))
        for p in old:
            self.assertFalse(p.exists())
        for p in edge + new:
            self.assertTrue(p.exists())

    def test_archives_are_pruned_too_and_empty_folders_go(self):
        (self.root / "alerts").mkdir()                          # Wazuh always has it
        old = self.day("archives", 2024, "Feb", 29)
        wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))
        self.assertFalse(old[0].exists())
        self.assertFalse((self.root / "archives" / "2024").exists())  # emptied month and year folders
        self.assertTrue((self.root / "archives").exists())

    def test_todays_files_and_unknown_files_are_never_touched(self):
        (self.root / "alerts").mkdir()
        current = [self.root / "alerts" / "alerts.json", self.root / "alerts" / "alerts.log"]
        for p in current:
            p.write_text("x")
        folder = self.root / "alerts" / "2020" / "Jan"
        folder.mkdir(parents=True)
        strange = [folder / "notes.txt", folder / "ossec-alerts-01.json.bak", folder / "ossec-alerts-99.json.gz"]
        for p in strange:
            p.write_text("x")
        (self.root / "alerts" / "1999").mkdir()                  # a folder that is not a month layout
        os.utime(current[0], (0, 0))                             # old modification times do not matter
        self.assertEqual(wr.prune(self.root, keep_days=365, today=date(2026, 11, 11)), [])
        for p in current + strange:
            self.assertTrue(p.exists(), p)

    def test_links_are_not_followed(self):
        # a link planted in the logs must not let the pruning delete files elsewhere
        outside = self.root / "outside"
        outside.mkdir()
        target = outside / "ossec-alerts-01.json.gz"
        target.write_text("keep me")
        folder = self.root / "alerts" / "2020"
        folder.mkdir(parents=True)
        (folder / "Jan").symlink_to(outside, target_is_directory=True)
        link = self.root / "alerts" / "2020" / "Feb"
        link.mkdir()
        (link / "ossec-alerts-01.json.gz").symlink_to(target)
        wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))
        self.assertTrue(target.exists())
        self.assertTrue((outside).exists())

    def test_numbered_rotations_of_a_day_go_too(self):
        # Wazuh splits a busy day by size: ossec-alerts-01-001.json.gz, ossec-archive-01-002.log.gz
        old = self.day("alerts", 2024, "Jan", 1, exts=("-001.json.gz", "-002.json.sum"))
        old += self.day("archives", 2024, "Jan", 1, exts=("-001.log.gz",))
        wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))
        for p in old:
            self.assertFalse(p.exists(), p)

    def test_a_folder_it_cannot_read_is_an_error_not_nothing_to_delete(self):
        self.day("alerts", 2020, "Jan", 1)
        (self.root / "alerts").chmod(0)
        self.addCleanup((self.root / "alerts").chmod, 0o755)
        if os.access(self.root / "alerts", os.R_OK):
            self.skipTest("running as root: permissions are not enforced")
        with self.assertRaises(OSError):
            wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))

    def test_missing_logs_are_an_error(self):
        with self.assertRaises(OSError):                      # the volume is not mounted: say so
            wr.prune(self.root / "nope", keep_days=365, today=date(2026, 11, 11))

    def test_a_month_folder_swapped_for_a_link_while_pruning_deletes_nothing_through_it(self):
        today = self.day("alerts", 2026, "Nov", 11, exts=(".json",))
        self.day("alerts", 2020, "Jan", 11, exts=(".json",))
        jan = self.root / "alerts" / "2020" / "Jan"
        real_scandir, real_open = os.scandir, os.open

        swapped = []

        def swap():
            # between listing 2020 and reading 2020/Jan, Jan becomes a link to this month
            # (os is patched for the whole process: the swap itself must not swap again)
            if not swapped:
                swapped.append(True)
                for f in jan.iterdir():
                    f.unlink()
                jan.rmdir()
                os.symlink(self.root / "alerts" / "2026" / "Nov", jan)

        def scandir(path=".", *a):
            if not isinstance(path, int) and str(path).endswith("2020/Jan"):
                swap()
            return real_scandir(path, *a)

        def open_(path, *a, **kw):
            if path == "Jan" or str(path).endswith("2020/Jan"):
                swap()
            return real_open(path, *a, **kw)

        with unittest.mock.patch.object(wr.os, "scandir", side_effect=scandir), \
                unittest.mock.patch.object(wr.os, "open", side_effect=open_):
            try:
                wr.prune(self.root, keep_days=365, today=date(2026, 11, 11))
            except OSError:
                pass                                          # refusing to open the link is fine
        self.assertTrue(swapped)                              # the swap did happen
        self.assertTrue(today[0].exists())

    def test_a_failed_pass_is_logged_and_retried_within_the_hour(self):
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 2:
                raise StopIteration

        with unittest.mock.patch.object(wr, "ROOT", self.root / "not-mounted"), \
                unittest.mock.patch.object(wr.time, "sleep", side_effect=sleep), \
                self.assertLogs("kiz.wazuh-retention", "ERROR") as logs, self.assertRaises(StopIteration):
            wr.run()
        self.assertEqual(sleeps, [3600, 3600])
        self.assertIn("could not delete old Wazuh alert files", logs.output[0])

    def test_keep_days_must_be_a_positive_number(self):
        for bad in ("", "0", "-1", "abc", "1.5"):
            with self.assertRaises(ValueError, msg=bad):
                wr.keep_days_from(bad)
        self.assertEqual(wr.keep_days_from("365"), 365)


REPO = Path(__file__).resolve().parents[2]


class ServiceTest(unittest.TestCase):
    """The wazuh-retention service: only the logs volume, as the wazuh user, no network."""

    def block(self):
        text = (REPO / "compose.yaml").read_text()
        start = text.index("\n  wazuh-retention:\n")
        end = text.find("\n\n", start + 1)
        return text[start:end]

    def test_the_service_can_only_touch_wazuh_logs(self):
        b = self.block()
        self.assertIn('command: ["wazuh-retention"]', b)
        self.assertIn("- wazuh_logs:/wazuh-logs\n", b + "\n")            # read-write: it deletes
        for other in ("kiz-state", "docker.sock", "hostfs", "ports:", "env_file", "PASSWORD"):
            self.assertNotIn(other, b)
        self.assertIn('user: "${KIZ_WAZUH_UID:-999}:${KIZ_WAZUH_GID:-999}"', b)  # wazuh owns the files
        self.assertIn("network_mode: none", b)
        self.assertIn("read_only: true", b)
        self.assertIn("cap_drop: [ALL]", b)
        self.assertIn("KIZ_WAZUH_KEEP_DAYS: ${KIZ_WAZUH_KEEP_DAYS:-365}", b)

    def test_kiz_watches_it_like_its_other_parts(self):
        from kiz_core.zabbix import selfmon
        keys = dict(selfmon.STACK_CHECKS)
        self.assertEqual(keys["Wazuh log cleaner"], 'proc.num[,,,"kiz_core wazuh-retention"]')
        self.assertEqual(selfmon.SERVICE_OF["Wazuh log cleaner"], "wazuh-retention")


# ./kiz stand-in for `./kiz exec -T wazuh.indexer curl … -X METHOD … URL`: logs "METHOD path body" and
# answers from $REPLIES/<METHOD> <path without query>, whose first line is the HTTP status.
KIZ = r"""#!/usr/bin/env bash
here="$(cd "$(dirname "$0")" && pwd)"
method=GET url=""
for a in "$@"; do case "$prev" in -X) method="$a" ;; esac; prev="$a"; [[ "$a" == https://* ]] && url="$a"; done
path="${url#https://wazuh.indexer:9200}"
body="$(cat)"
echo "$method $path $body" >> "$here/calls.log"
echo "$*" >> "$here/argv.log"
name="$method ${path%%\?*}"
reply="$REPLIES/${name//\//_}"
if [[ -f "$reply" ]]; then status="$(head -1 "$reply")"; tail -n +2 "$reply"; else status=200; echo '{}'; fi
# like the indexer: a policy that was written is there to read afterwards (as version 8)
if [[ "$method" == PUT && "$status" == 20? && "$path" == /_plugins/_ism/policies/* ]]; then
  name="GET ${path%%\?*}"
  printf '200\n{"_seq_no": 8, "_primary_term": 1, %s' "${body#\{}" > "$REPLIES/${name//\//_}"
fi
printf '\n%s' "$status"
"""


class IsmScriptTest(unittest.TestCase):
    """scripts/update-wazuh-retention.sh: the indexer keeps Wazuh's alerts searchable for 90 days."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "update-wazuh-retention.sh", self.root / "scripts")
        for lib in (REPO / "scripts" / "lib").glob("*.sh"):
            shutil.copy(lib, self.root / "scripts" / "lib")
        (self.root / "kiz").write_text(KIZ)
        (self.root / "kiz").chmod(0o755)
        (self.root / ".env").write_text("")
        self.replies = Path(self.tmp.name) / "replies"
        self.replies.mkdir()
        self.reply("GET", "/_plugins/_ism/policies/kiz-wazuh-retention", 404, {"status": 404})

    def reply(self, method, path, status, body):
        name = f"{method} {path}".replace("/", "_")
        (self.replies / name).write_text(f"{status}\n{json.dumps(body)}")

    def run_it(self, **env):
        return subprocess.run([str(self.root / "scripts" / "update-wazuh-retention.sh")], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=60,
                              env={**os.environ, "REPLIES": str(self.replies), "KIZ_WAIT_SECONDS": "0", **env})

    def calls(self):
        f = self.root / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    def put(self):
        puts = [c for c in self.calls() if c.startswith("PUT /_plugins/_ism/policies/kiz-wazuh-retention")]
        return puts

    def test_every_indexer_request_has_a_time_limit(self):
        # a hung indexer must not stop ./kiz update for ever (KIZ_WAIT_SECONDS counts only the sleeps)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = (self.root / "argv.log").read_text().splitlines()
        self.assertTrue(argv)
        for a in argv:
            self.assertIn("--max-time", a)

    def test_a_new_indexer_gets_a_90_day_policy_for_wazuhs_dated_indices(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        [put] = self.put()
        policy = json.loads(put.split(" ", 2)[2])["policy"]
        self.assertIn("Managed by kiz", policy["description"])
        self.assertEqual(policy["states"][0]["transitions"], [{"state_name": "delete", "conditions": {"min_index_age": "90d"}}])
        self.assertEqual(policy["states"][1]["actions"], [{"delete": {}}])
        patterns = policy["ism_template"][0]["index_patterns"]
        self.assertEqual(patterns, ["wazuh-alerts-*", "wazuh-archives-*", "wazuh-monitoring-*", "wazuh-statistics-*"])
        # the indices that exist already get it too (new ones get it from ism_template)
        [add] = [c for c in self.calls() if c.startswith("POST /_plugins/_ism/add/")]
        self.assertIn("wazuh-alerts-*,wazuh-archives-*,wazuh-monitoring-*,wazuh-statistics-*", add)
        self.assertIn('"policy_id": "kiz-wazuh-retention"', add)
        self.assertIn("90 days", r.stderr + r.stdout)

    def test_the_days_can_be_changed_in_env(self):
        (self.root / ".env").write_text("KIZ_WAZUH_SEARCH_DAYS=30\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('"min_index_age": "30d"', self.put()[0])
        for bad in ("0", "abc", "9d", "-5"):
            (self.root / ".env").write_text(f"KIZ_WAZUH_SEARCH_DAYS={bad}\n")
            r = self.run_it()
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertIn("KIZ_WAZUH_SEARCH_DAYS", r.stderr)

    def kiz_policy(self, days, description="Managed by kiz: ..."):
        self.reply("GET", "/_plugins/_ism/policies/kiz-wazuh-retention", 200, {
            "_seq_no": 7, "_primary_term": 1,
            "policy": {"description": description, "states": [
                {"name": "search", "actions": [],
                 "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
                {"name": "delete", "actions": [{"delete": {}}], "transitions": []}]}})

    def test_running_again_changes_nothing(self):
        self.kiz_policy(90)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.put(), [])

    EXPLAIN = "/_plugins/_ism/explain/wazuh-alerts-*,wazuh-archives-*,wazuh-monitoring-*,wazuh-statistics-*"

    def explain(self, indices):
        """indices: {name: (policy_id, policy_seq_no)}"""
        body = {name: {"index.plugins.index_state_management.policy_id": pid, "policy_id": pid, "policy_seq_no": seq}
                for name, (pid, seq) in indices.items()}
        body["total_managed_indices"] = len(indices)
        self.reply("GET", self.EXPLAIN, 200, body)

    def changes(self):
        return [c for c in self.calls() if c.startswith("POST /_plugins/_ism/change_policy/")]

    def test_new_days_update_the_policy_and_the_indices_that_use_it(self):
        self.kiz_policy(90)                                  # version 7; the change makes it 8
        (self.root / ".env").write_text("KIZ_WAZUH_SEARCH_DAYS=180\n")
        self.explain({"wazuh-alerts-4.x-2026.11.10": ("kiz-wazuh-retention", 7),
                      "wazuh-alerts-4.x-2026.11.11": ("kiz-wazuh-retention", 8),
                      "wazuh-alerts-4.x-2026.11.09": ("someone-elses", 6)})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        [put] = self.put()
        self.assertIn("if_seq_no=7&if_primary_term=1", put)
        self.assertIn('"min_index_age": "180d"', put)
        [change] = self.changes()
        self.assertIn("/_plugins/_ism/change_policy/wazuh-alerts-4.x-2026.11.10 ", change)  # ours, older version
        self.assertNotIn("2026.11.09", change)                                             # someone else's
        self.assertNotIn("2026.11.11", change)                                             # already current

    def test_a_new_indexer_without_any_wazuh_index_yet_is_no_failure(self):
        # the indexer answers 400 to explain when no index matches (./kiz install on a new dev EC2, 2026-11-14)
        self.reply("GET", self.EXPLAIN, 400, {"error": {"root_cause": [{"type": "action_request_validation_exception",
                   "reason": "Validation Failed: 1: no documents to get;"}]}, "status": 400})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.changes(), [])
        self.assertEqual(len(self.put()), 1)                       # the policy is still made (new indices get it)

    def test_another_400_from_explain_is_still_a_failure(self):
        self.reply("GET", self.EXPLAIN, 400, {"error": {"reason": "something else"}, "status": 400})
        self.assertNotEqual(self.run_it().returncode, 0)

    def test_a_run_that_stopped_half_way_is_finished_by_the_next(self):
        # the policy was changed, then the indexer stopped answering before the indices were moved
        self.kiz_policy(180)
        (self.root / ".env").write_text("KIZ_WAZUH_SEARCH_DAYS=180\n")
        self.explain({"wazuh-alerts-4.x-2026.11.10": ("kiz-wazuh-retention", 6)})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.put(), [])
        self.assertEqual(len(self.changes()), 1)

    def test_many_indices_are_moved_in_requests_of_a_safe_length(self):
        self.kiz_policy(180)
        (self.root / ".env").write_text("KIZ_WAZUH_SEARCH_DAYS=180\n")
        self.explain({f"wazuh-alerts-4.x-2026.{m:02d}.{d:02d}": ("kiz-wazuh-retention", 6)
                      for m in range(1, 13) for d in range(1, 29)})          # 336 indices
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        changes = self.changes()
        self.assertGreater(len(changes), 1)
        moved = []
        for c in changes:
            path = c.split(" ", 2)[1]
            self.assertLessEqual(len(path), 3500)                # OpenSearch refuses request lines over 4 KB
            moved += path.rsplit("/", 1)[1].split(",")
        self.assertEqual(len(moved), 336)

    def test_failures_inside_a_200_answer_are_failures(self):
        self.kiz_policy(90)
        self.explain({"wazuh-alerts-4.x-2026.11.10": ("kiz-wazuh-retention", 6)})
        self.reply("POST", "/_plugins/_ism/change_policy/wazuh-alerts-4.x-2026.11.10", 200, {
            "updated_indices": 0, "failures": True,
            "failed_indices": [{"index_name": "wazuh-alerts-4.x-2026.11.10", "reason": "index is closed"}]})
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("index is closed", r.stderr)

    def test_indices_under_another_policy_are_expected_to_fail_the_add_and_others_are_not(self):
        add = "/_plugins/_ism/add/wazuh-alerts-*,wazuh-archives-*,wazuh-monitoring-*,wazuh-statistics-*"
        self.reply("POST", add, 200, {"updated_indices": 1, "failures": True, "failed_indices": [
            {"index_name": "a", "reason": "This index already has a policy, use the update policy API to update index policies."}]})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.reply("POST", add, 200, {"updated_indices": 0, "failures": True, "failed_indices": [
            {"index_name": "b", "reason": "Failed to add policy"}]})
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Failed to add policy", r.stderr)

    def test_a_policy_with_that_name_not_made_by_kiz_is_left_alone(self):
        self.kiz_policy(30, description="our own retention")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.put(), [])
        self.assertIn("not made by kiz", r.stderr)

    def test_an_indexer_that_does_not_answer_stops_with_a_message(self):
        self.reply("GET", "/", 503, {"error": "starting"})
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Wazuh indexer", r.stderr)
        self.assertEqual(self.put(), [])

    def test_a_failed_write_is_not_reported_as_done(self):
        self.reply("PUT", "/_plugins/_ism/policies/kiz-wazuh-retention", 400, {"error": "bad request"})
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("400", r.stderr)
        self.assertNotIn("90 days", r.stdout)

    def test_the_admin_certificate_never_leaves_the_indexer_container(self):
        self.run_it()
        text = (REPO / "scripts" / "update-wazuh-retention.sh").read_text()
        self.assertIn("exec -T wazuh.indexer curl", text)
        self.assertNotIn("docker cp", text)


if __name__ == "__main__":
    unittest.main()

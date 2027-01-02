"""kiz-core command line. Run inside the kiz-core container via ./kiz core <command>."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys

from . import __version__, router
from .config import DEFAULT_PATH, ConfigError, load
from .events import SEVERITIES, Event
from .zabbix.api import ZabbixError

ZABBIX_URL = os.environ.get("ZABBIX_URL", "http://zabbix-web:8080/api_jsonrpc.php")


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _warn_not_set_up(cfg) -> None:
    if cfg.not_set_up:
        print(f"notifications are off for: {', '.join(cfg.not_set_up)} (empty in .env). "
              "Turn Teams on with: ./kiz notify set-teams-url", file=sys.stderr)


def cmd_check_config(args) -> int:
    cfg = load(args.config)
    _print({"channels": {n: c.type_name for n, c in cfg.channels.items()},
            "routes": [vars(r) for r in cfg.routes], "not_set_up": cfg.not_set_up})
    _warn_not_set_up(cfg)
    return 0


def cmd_secrets_skip(args) -> int:
    """The file names config/kiz.toml skips in the secret scan, one a line, then an end line: a list cut short is no
    list (scripts/lib/secrets-skip.sh)."""
    for name in load(args.config).secrets_skip:
        print(name)
    print("secrets-skip: complete")
    return 0


def cmd_bootstrap(args) -> int:
    from .zabbix import bootstrap
    from .zabbix.api import ZabbixAPI

    password = os.environ.get("KIZ_ZABBIX_ADMIN_PASSWORD")
    if not password:
        raise ConfigError("KIZ_ZABBIX_ADMIN_PASSWORD is not set (./kiz install writes it to .env)")
    psk = os.environ.get("KIZ_ZABBIX_AGENT_PSK", "")
    if not psk:
        raise ConfigError("KIZ_ZABBIX_AGENT_PSK is not set: run ./kiz update (it makes the agents' key in .env)")
    own = bootstrap.check_self_psk(os.environ.get("KIZ_ZABBIX_SELF_PSK", ""), psk)
    cfg = load(args.config)
    api = ZabbixAPI(ZABBIX_URL)
    api.wait_ready()
    result = bootstrap.apply(api, cfg, password, agent_psk=bootstrap.check_agent_psk(psk), self_psk=own)
    _print(result)
    if result.get("agents_not_moved"):
        # said, not failed: all else is in place, and a failure would stop ./kiz install and ./kiz update
        # before their later steps on every run while Zabbix keeps refusing
        print(f"WARN: Zabbix refused to move these hosts to the agents' key, so they still take agents without "
              f"the key: {', '.join(result['agents_not_moved'])}. Zabbix's reason is in the line above; "
              "./kiz update tries them again.", file=sys.stderr)
    for name in result.get("autoregistration_by_others", []):
        print(f"WARN: kiz server's Zabbix has an autoregistration action kiz did not make ({name}): it still makes "
              "a host for any agent holding the key every server shared, so another server could appear as a new "
              "one. kiz leaves it: someone made it in Zabbix.", file=sys.stderr)
    return 0


def cmd_zabbix_host_key(args) -> int:
    """./kiz agent-key --copy zabbix <host>, on kiz server: the host's own key alone on stdout, what was done on
    stderr. Nothing is asked of Zabbix before the name and the keys are checked."""
    from .zabbix import bootstrap, hostkey
    from .zabbix.api import ZabbixAPI

    host = hostkey.check_name(args.host)
    password = os.environ.get("KIZ_ZABBIX_ADMIN_PASSWORD")
    if not password:
        raise ConfigError("KIZ_ZABBIX_ADMIN_PASSWORD is not set (./kiz install writes it to .env)")
    master = os.environ.get("KIZ_ZABBIX_AGENT_MASTER_KEY", "")
    try:
        hostkey.check_master(master, os.environ.get("KIZ_ZABBIX_AGENT_PSK", ""),
                             os.environ.get("KIZ_ZABBIX_SELF_PSK", ""))
        api = ZabbixAPI(ZABBIX_URL)
        api.wait_ready()
        bootstrap.login_admin(api, password)
        key, said = hostkey.apply(api, master, host)
    except (ZabbixError, ConfigError) as e:
        # Zabbix's errors repeat the values it refused: never the key or the master key
        print(f"kiz: the Zabbix key of {host} was not made: {hostkey.scrub(str(e))}. Whether kiz server's parts "
              "run (on kiz server): ./kiz status", file=sys.stderr)
        return 1
    print(said, file=sys.stderr)
    sys.stdout.write(key + "\n")
    return 0


def cmd_send(args) -> int:
    cfg = load(args.config)
    event = Event(severity=args.severity, title=args.title, message=args.message,
                  host=args.host, category=args.category)
    results = router.dispatch(cfg, event, only=args.channel or None)
    _print(results)
    if not results:
        print("no route matched this event", file=sys.stderr)
        return 3
    return 0 if all(v == "ok" for v in results.values()) else 2


def cmd_test_notify(args) -> int:
    cfg = load(args.config)
    names = args.channel or list(cfg.channels)
    if not names:
        print("no notification channel is set up yet", file=sys.stderr)
        _warn_not_set_up(cfg)
        return 3
    for name in names:
        if name in cfg.not_set_up:
            print(f"channel {name!r} is not set up yet", file=sys.stderr)
            _warn_not_set_up(cfg)
            return 3
        if name not in cfg.channels:
            known = ", ".join(sorted(cfg.channels)) or "none"
            print(f"unknown channel {name!r} (set up: {known})", file=sys.stderr)
            return 2
    event = Event(severity="info", category="test", title="kiz test notification",
                  message="If you can read this, this channel works.", host=cfg.site_name)
    results = router.dispatch(cfg, event, only=names)
    _print(results)
    return 0 if all(v == "ok" for v in results.values()) else 2


def cmd_heartbeat(args) -> int:
    from .serve import heartbeat
    _print(heartbeat(load(args.config), ZABBIX_URL))
    return 0


def cmd_serve(args) -> int:
    from .serve import serve
    serve(load(args.config), ZABBIX_URL, args.config)
    return 0


def _notify_new(args, findings, old, result, os_cards: bool = False):
    """Ready one summary for new Critical/High findings and the CVEs cards gained, on the direct path (routes by
    severity), and give what sends it once the result is saved (findings.store), or None: nothing to tell. What it
    owes is written first, and what a channel missed is kept, for kiz-core's round to send again
    (publish.retry_scans). os_cards (a server's scan): what its kiz agent told of its OS is not told again
    (findings.os_look)."""
    from .findings import publish
    view = findings.os_look(findings.FINDINGS_DIR, result) if os_cards else None
    alerts, added = findings.to_tell(old, result, view and view.before, view and view.places)
    if not alerts:
        return None
    source = result["source"]
    path, what = publish.scan_unsent_path(source, findings.FINDINGS_DIR), f"{source} scan"
    # unreadable: kiz-core runs with the kiz.toml it read when it started, and sends them once it can read this one
    notify, unread = router.notifier_on_disk(args.config)
    # staged before the result is saved: owed only once it is (publish.owed)
    result_file = findings._path(source, findings.FINDINGS_DIR)
    ready = publish.stage(path, publish.owed_if_readable(path, what, result_file), alerts, added, notify, source,
                          what, result_file)

    def send() -> dict:
        if notify is None:
            print(f"notification skipped: kiz.toml could not be read ({unread}; fix config/kiz.toml on kiz server)"
                  + ("; kiz-core sends it within 5 minutes" if ready.written else ""), file=sys.stderr)
            return {}
        return publish.send(path, ready, alerts, added, publish.still_there(result, view), notify, source, what,
                            sure=view.complete if view else True)
    return send


def _unreadable(source: str, aws: bool, why, removing: bool = False) -> int:
    """A stored result kiz server cannot read: say so, and the ./kiz remove that starts that target over."""
    start_over = f"./kiz remove --aws {source} all" if aws else \
        f"./kiz remove {'kiz-server' if source == 'kiz server' else source} /"
    kept = "so nothing was removed: kiz server cannot tell which of its results are which" if removing else \
        "so nothing was stored: storing this scan over them would drop everything it did not read"
    print(f"kiz: kiz server's stored results of {source} could not be read ({why}), {kept}. To start {source}'s "
          f"results over (the unreadable file is kept aside), run this on your PC, then scan again:\n  {start_over}",
          file=sys.stderr)
    return 1


def _unsettled(source: str, why, removing: bool = False) -> int:
    """A result kiz server must not change now: what it staged of its alerts cannot be judged or written down."""
    did = "nothing was removed" if removing else "this scan was not stored"
    print(f"kiz: kiz server could not record which alerts of {source} are still owed ({why}), so {did}: changing "
          f"its results now could send an alert twice or never. Check that kiz server's disk has room and works, "
          f"then run it again", file=sys.stderr)
    return 1


def _own_source(source: str, rename: str) -> bool:
    """Whether source names the file of results kiz-core writes itself (the OS configuration checks, the kiz agents'
    host lines): a scan stored there would overwrite those cards, and they the scan. Said, with how to rename."""
    from . import agent_apps, agent_hosts, agent_os, findings, sca
    for own in (sca.SOURCE, agent_hosts.SOURCE, agent_apps.SOURCE, agent_os.SOURCE):
        if findings._path(source, findings.FINDINGS_DIR) == findings._path(own, findings.FINDINGS_DIR):
            print(f"kiz: this cannot be scanned under the name {source}: kiz server keeps its own results ({own}) "
                  f"in that file. {rename}, then scan it again", file=sys.stderr)
            return True
    return False


def cmd_ingest_host(args) -> int:
    """Read a scan bundle (tar on stdin) for one host and store its findings: only the apps under the folders
    it scanned are replaced (findings.merge_host)."""
    import tarfile
    import tempfile
    from pathlib import Path

    from . import findings
    from .findings import publish
    from .findings.build import host_findings, with_history
    from .findings.eol import EolDB

    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as tar:
            tar.extractall(d, filter="data")
        result = host_findings(Path(d), EolDB())

    if _own_source(result["source"], "Give the server another name in ~/.ssh/config on your PC (Host)"):
        return 1

    def merge(old, new, today):
        return with_history(findings.merge_host(old, new, today), old)

    try:
        # the server's OS cards are compared with what the kiz agent's look shows: not while kiz-core takes that look
        with findings.os_cards_locked(findings.FINDINGS_DIR):
            path, sent, result = findings.store(result, merge,
                                                lambda old, res: _notify_new(args, findings, old, res, os_cards=True))
    except findings.StoredResultUnreadable as e:
        return _unreadable(result["source"], False, e)
    except publish.Unsettled as e:
        return _unsettled(result["source"], e)
    _print({"source": result["source"], "findings": len(result["findings"]),
            "eol_checked": len(result["inventory"]), "notified": sent, "saved": str(path)})
    return 0


def cmd_ingest_aws(args) -> int:
    """Read an AWS inventory (JSON on stdin) and store EoL findings: only the regions it read are replaced."""
    from . import findings
    from .findings import publish
    from .findings.build import aws_findings
    from .findings.eol import EolDB

    tz = None
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(load(args.config).timezone)
    except Exception:  # nosec B110 - no config yet: the machine's time zone is good enough for a time
        pass
    if _own_source(args.source, "Give the AWS profile another name in ~/.aws/config on your PC"):
        return 1
    inv = json.load(sys.stdin)
    result = aws_findings(inv, args.source, args.group or f"AWS {args.source}", EolDB(), tz=tz)
    try:
        path, sent, result = findings.store(result, findings.merge_aws,
                                            lambda old, res: _notify_new(args, findings, old, res))
    except findings.StoredResultUnreadable as e:
        return _unreadable(result["source"], True, e)
    except publish.Unsettled as e:
        return _unsettled(result["source"], e)
    _print({"source": result["source"], "assets": len(result["assets"]), "findings": len(result["findings"]),
            "notified": sent, "saved": str(path)})
    return 0


def cmd_dashboard(args) -> int:
    from .dashboard.server import run
    run(ZABBIX_URL)
    return 0


def cmd_otlp_gateway(args) -> int:
    from .otlp_gateway import serve
    return serve()


def cmd_docker_images(args) -> int:
    """Print the images a scan bundle uses that Trivy may pull (one per line), for `./kiz scan-ingest`; on stderr, the
    others and why. A target names them: they could point kiz server at any registry, or be read as Trivy's options."""
    from pathlib import Path

    from .config import load_image_registries
    from .findings.docker import images_in_bundle, printable, refused_images
    try:
        allowed = load_image_registries(args.config)
    except ConfigError as e:
        print(f"kiz: {e}. No image was scanned. Fix config/kiz.toml on kiz server, then scan again.", file=sys.stderr)
        return 1
    bundle = Path(args.bundle)
    for ref in images_in_bundle(bundle, allowed):
        print(ref)
    for ref, (places, (why, registry)) in sorted(refused_images(bundle, allowed).items()):
        where = ", ".join(printable(p, 120) for p in places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")
        because = ("it is not an image name (Trivy could read it as an option)" if why == "form" else
                   f"kiz server may not pull from the registry {printable(registry, 120)}. If you trust it, add it to "
                   "config/kiz.toml [images] registries on kiz server, then scan again")
        print(f"kiz: WARN: image {printable(ref)} ({where}) was not checked: {because}", file=sys.stderr)
    return 0


def cmd_wazuh_forward(args) -> int:
    from .wazuh import run
    run()
    return 0


def cmd_wazuh_retention(args) -> int:
    from .wazuh_retention import run
    run()
    return 0


def cmd_scan_status(args) -> int:
    """./kiz scan: the agent list (agent_control -l) on stdin, unless --no-agents."""
    import datetime
    from pathlib import Path
    from . import findings, scan_status
    tz = None
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(load(args.config).timezone)
    except Exception:  # nosec B110 - no config yet: the machine's time zone is good enough for a date
        pass
    # stdin: agent_control -l, then agent_upgrade -l (scripts/scan.sh)
    text = "" if args.no_agents else sys.stdin.read()
    agents = None if args.no_agents else scan_status.parse_agents(text)
    results = findings.load_all(Path(args.findings_dir)) if args.findings_dir else findings.load_all()
    outdated, zabbix = scan_status.parse_outdated(text), scan_status.parse_zabbix(text)
    zabbix_shared = scan_status.parse_zabbix_shared(text)
    from .wazuh import SPOOL
    reports = None if args.no_agents else scan_status.kiz_agent_reports(Path(args.spool_dir) if args.spool_dir else SPOOL)
    ids = None if args.no_agents else scan_status.parse_agent_ids(text)
    listed = scan_status.rows(agents, results, datetime.datetime.now(tz).astimezone(tz), outdated=outdated,
                              zabbix=zabbix, zabbix_shared=zabbix_shared, reports=reports, ids=ids,
                              skip=_secrets_skip(args))
    check = "./kiz server status" if args.from_pc else "./kiz status"
    sys.stdout.write(scan_status.render(listed, color=args.color, agents_known=agents is not None, check=check,
                                        versions_known=outdated is not None, zabbix_known=zabbix is not None,
                                        reports_known=reports is not None))
    if re.search(r"^kiz-filebeat: missing\s*$", text, re.M):
        sys.stdout.write(scan_status.render_filebeat_missing(args.color))
    elif re.search(r"^kiz-filebeat: unknown\s*$", text, re.M):
        sys.stdout.write(scan_status.render_filebeat_unknown(args.color, check))
    return 0


def _secrets_skip(args) -> list[str] | None:
    """config/kiz.toml's files to skip; None when it cannot be read (the agents' lists are then not compared)."""
    try:
        return load(args.config).secrets_skip
    except ConfigError:
        return None


def cmd_kiz_agent_reported(args) -> int:
    """./kiz update and ./kiz scan <target>: whether the agent <name> (agent_control -l on stdin) has its kiz agent's
    report, printed as kiz-reported=ok | never | stale:<hours> | old | older | nofiles | noos | settings | cannot:<status> | skip | not-connected | unknown (the reports could not be
    read). The exit status says only that it answered: docker exec exits 1 for a stopped kiz-core too."""
    import time
    from pathlib import Path
    from . import scan_status
    from .wazuh import SPOOL
    text = sys.stdin.read()
    if scan_status.parse_agents(text).get(args.name) != "Active":
        print("kiz-reported=not-connected")
        return 0
    reports = scan_status.kiz_agent_reports(Path(args.spool_dir) if args.spool_dir else SPOOL)
    if reports is None:
        print("kiz-reported=unknown")
        return 0
    said, hours = scan_status.kiz_agent_state(args.name, reports, scan_status.parse_agent_ids(text), time.time(),
                                              _secrets_skip(args))
    print(f"kiz-reported={said}" + (f":{hours}" if said == "stale" else ""))
    return 0


def cmd_outdated_agents(args) -> int:
    """./kiz update: agent_upgrade -l on stdin; the agents to upgrade, each with its command."""
    from . import scan_status
    outdated = scan_status.parse_outdated(sys.stdin.read())
    if outdated is None:   # an error from agent_upgrade (on stdout): ./kiz update asks again
        return 1
    sys.stdout.write(scan_status.render_outdated(outdated, color=args.color))
    return 0


def cmd_otel_hosts(args) -> int:
    """The servers whose Collector sends to kiz server's gateway, for ./kiz scan <target> (read-only)."""
    import os
    import time
    from pathlib import Path
    from . import otlp_gateway
    path = Path(args.seen) if args.seen else otlp_gateway.SEEN
    try:
        text = otlp_gateway.hosts_lines(path, time.time(), os.environ.get("KIZ_CA_PORT") or "9000",
                                        os.environ.get("KIZ_OTLP_PORT") or "4318")
    except (OSError, ValueError) as e:
        print(f"kiz: could not read {path}, where the gateway notes each server's Collector: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


def cmd_otel_token(args) -> int:
    """./kiz agent-key --print otel <name> on kiz server: note that <name> was given a token (kiz_core/otel_cards.py
    says when its values never come). Fails for a name kiz gives no token, or when it cannot be written."""
    from . import otel_cards
    try:
        otel_cards.note_token(args.name)
    except (OSError, ValueError) as e:
        print(f"kiz: could not note that {args.name!r} was given a token: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_zabbix_hosts(args) -> int:
    """The hosts whose Zabbix agent sends to kiz server (read-only: the dashboard's token)."""
    from . import scan_status
    from .zabbix.api import ZabbixAPI
    from .zabbix.dashuser import TOKEN_PATH
    try:
        token = TOKEN_PATH.read_text().strip()
    except OSError as e:
        raise ConfigError(f"the dashboard's Zabbix token is missing ({TOKEN_PATH}): run ./kiz update") from e
    api = ZabbixAPI(ZABBIX_URL, timeout=20)
    api.token = token
    sys.stdout.write(scan_status.zabbix_lines(api))
    return 0


def cmd_forget(args) -> int:
    """./kiz remove <target> <folder> / --aws <profile> <region>: drop them from kiz server's stored results."""
    from pathlib import Path
    from . import findings
    from .findings import publish
    directory = Path(args.findings_dir) if args.findings_dir else findings.FINDINGS_DIR
    if args.secrets and args.folder is None:
        print("kiz remove: --secrets goes with a folder (./kiz remove <target> <folder> --secrets)", file=sys.stderr)
        return 2
    if args.folder is not None:
        if not args.folder.startswith("/"):
            print(f"kiz remove: {args.folder} is not a full path (it starts with /, as ./kiz scan shows it)",
                  file=sys.stderr)
            return 2
        folder = args.folder.rstrip("/") or "/"
        what, remove, part = ("secret values in apps", findings.remove_secrets, folder) if args.secrets else \
            ("apps", findings.remove_folder, folder)
    else:
        what, remove, part = "regions", findings.remove_region, args.region
    try:
        gone = findings.forget(args.source, remove, part, directory)
    except findings.StoredResultUnreadable as e:
        return _unreadable(args.source, args.folder is None, e, removing=True)
    except publish.Unsettled as e:
        return _unsettled(args.source, e, removing=True)
    if gone == ["(unreadable)"]:
        print(f"kiz server could not read the stored results of {args.source}: they were put aside. "
              f"The next scan of {args.source} starts over.")
        return 0
    if gone is None:
        print(f"kiz remove: kiz server has no results of {args.source}", file=sys.stderr)
        return 1
    if not gone:
        stored = findings.previous(args.source, directory) or {}
        if args.folder is not None and args.secrets:
            have = sorted({str(f["app"]) for f in stored.get("findings") or [] if f.get("kind") == "secret" and f.get("app")})
            print(f"kiz remove: {args.source} has no secret values under {args.folder}." + (
                " Its apps with secret values:" + "".join(f"\n  {h}" for h in have) if have else ""), file=sys.stderr)
            return 1
        if args.folder is not None:
            have = sorted(str(a.get("dir")) for a in findings.apps_of(stored))
        else:
            have = sorted({str(x.get("region")) for x in stored.get("assets") or [] if x.get("region")}
                          | set(stored.get("regions") or {}))
        print(f"kiz remove: {args.source} has no {what} under {args.folder or args.region}. Its {what}:"
              + "".join(f"\n  {h}" for h in have) if have else
              f"kiz remove: {args.source} has no {what} on kiz server", file=sys.stderr)
        return 1
    print(f"removed from kiz server ({args.source}): " + ("the secret values found in " if args.secrets else "")
          + ", ".join(gone))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="kiz-core", description=f"kiz core (kiz-core) {__version__}")
    p.add_argument("--config", default=DEFAULT_PATH)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("check-config", help="validate config/kiz.toml").set_defaults(func=cmd_check_config)
    sub.add_parser("secrets-skip", help="the file names config/kiz.toml skips in the secret scan").set_defaults(
        func=cmd_secrets_skip)
    sub.add_parser("bootstrap", help="apply notification settings to Zabbix").set_defaults(func=cmd_bootstrap)

    s = sub.add_parser("send", help="send an event on the direct path (bypasses Zabbix)")
    s.add_argument("--severity", required=True, choices=SEVERITIES)
    s.add_argument("--title", required=True)
    s.add_argument("--message", default="")
    s.add_argument("--host", default="")
    s.add_argument("--category", default="general")
    s.add_argument("--channel", action="append", help="send only to this channel (repeatable)")
    s.set_defaults(func=cmd_send)

    t = sub.add_parser("test-notify", help="send a test message to every (or the given) channel")
    t.add_argument("--channel", action="append")
    t.set_defaults(func=cmd_test_notify)

    sub.add_parser("heartbeat", help="run one heartbeat + self-check now").set_defaults(func=cmd_heartbeat)
    sub.add_parser("serve", help="run the daily heartbeat loop").set_defaults(func=cmd_serve)
    sub.add_parser("dashboard", help="serve the read-only dashboard on :8090").set_defaults(func=cmd_dashboard)
    sub.add_parser("otlp-gateway", help="take the target servers' values on :4318 (their certificates checked)"
                   ).set_defaults(func=cmd_otlp_gateway)
    sub.add_parser("wazuh-forward", help="forward Wazuh alerts to Zabbix (trapper)").set_defaults(func=cmd_wazuh_forward)
    sub.add_parser("wazuh-retention", help="delete Wazuh's daily alert files after KIZ_WAZUH_KEEP_DAYS (365)").set_defaults(
        func=cmd_wazuh_retention)
    di = sub.add_parser("docker-images", help="list the images a scan bundle uses")
    # never left out: an older kiz-core (not rebuilt by ./kiz update yet) does not know it, so it stops instead of
    # listing images of every registry
    di.add_argument("--allowed-registries", action="store_true", required=True,
                    help="list only the images of the registries kiz server may pull from")
    di.add_argument("bundle")
    di.set_defaults(func=cmd_docker_images)
    sub.add_parser("ingest-host", help="store findings from a host scan bundle (tar on stdin)").set_defaults(func=cmd_ingest_host)
    a = sub.add_parser("ingest-aws", help="store EoL findings from an AWS inventory (JSON on stdin)")
    a.add_argument("--source", required=True, help="name for this account, e.g. the AWS profile")
    a.add_argument("--group", help="map group label (default: AWS <source>)")
    a.set_defaults(func=cmd_ingest_aws)

    ss = sub.add_parser("scan-status", help="every target on one line (./kiz scan)")
    ss.add_argument("--no-agents", action="store_true", help="kiz server's Wazuh could not be asked")
    ss.add_argument("--color", action="store_true")
    # asked from a PC: kiz server's parts are checked with ./kiz server status there
    ss.add_argument("--from-pc", action="store_true")
    ss.add_argument("--findings-dir", help=argparse.SUPPRESS)
    ss.add_argument("--spool-dir", help=argparse.SUPPRESS)
    ss.set_defaults(func=cmd_scan_status)
    kr = sub.add_parser("kiz-agent-reported", help="whether a connected agent's kiz agent has reported (./kiz update)")
    kr.add_argument("name")
    kr.add_argument("--spool-dir", help=argparse.SUPPRESS)
    kr.set_defaults(func=cmd_kiz_agent_reported)
    oa = sub.add_parser("outdated-agents", help="the Wazuh agents to upgrade on their servers (./kiz update)")
    oa.add_argument("--color", action="store_true")
    oa.set_defaults(func=cmd_outdated_agents)
    oh = sub.add_parser("otel-hosts", help="the servers whose Collector sends to kiz server (the gateway's seen.json)")
    oh.add_argument("--seen", default=None, help=argparse.SUPPRESS)
    oh.set_defaults(func=cmd_otel_hosts)
    ot = sub.add_parser("otel-token", help="note that a target server was given a token (./kiz agent-key)")
    ot.add_argument("name")
    ot.set_defaults(func=cmd_otel_token)
    zh = sub.add_parser("zabbix-hosts", help="the servers whose Zabbix agent sends to kiz server")
    zh.set_defaults(func=cmd_zabbix_hosts)
    hk = sub.add_parser("zabbix-host-key", help="make a target server's Zabbix host and print its own key (kiz-bootstrap)")
    hk.add_argument("host")
    hk.set_defaults(func=cmd_zabbix_host_key)
    fg = sub.add_parser("forget", help="drop a folder's apps or a region from the stored results (./kiz remove)")
    fg.add_argument("source")
    which = fg.add_mutually_exclusive_group(required=True)
    which.add_argument("--folder")
    which.add_argument("--region")
    fg.add_argument("--secrets", action="store_true", help="only the secret values found in those apps (with --folder)")
    fg.add_argument("--findings-dir", help=argparse.SUPPRESS)
    fg.set_defaults(func=cmd_forget)

    args = p.parse_args(argv)
    logging.basicConfig(level=os.environ.get("KIZ_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    except ZabbixError as e:
        print(f"zabbix error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

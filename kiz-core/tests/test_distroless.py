"""The kiz-core image is distroless: Python and the libraries it needs, no shell, no package manager.

If a kiz container is taken over, there is no sh, apt or curl inside to take the next step with. The image is
put together in a build stage (python:3.14, with Debian's security fixes) and copied onto a distroless base
pinned by digest. What could break silently, a missing library, CA certificates or time zones, is checked
while the image is built (kiz_core/image_check.py), so a broken image is never started.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kiz_core import image_check
from tests.tools import missing

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = (REPO / "kiz-core" / "Dockerfile").read_text()
VERSIONS = (REPO / "versions.env").read_text()


def final_stage(text):
    return text[[m.start() for m in re.finditer(r"^FROM ", text, re.M)][-1]:]


class DebianFixesTest(unittest.TestCase):
    """The build stage's apt-get upgrade brings Debian's security fixes into kiz-core: a layer from the build cache
    keeps the packages of the day it was built (libzstd1 1.5.7+dfsg-1 stayed after Debian's +deb13u1, 2026-11-26)."""

    def service(self, name):
        compose = (REPO / "compose.yaml").read_text()
        m = re.search(rf"^  {name}:\n((?:    .*\n|\n)+)", compose, re.M)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_every_compose_build_of_kiz_core_runs_each_step_again(self):
        # ./kiz install, ./kiz update and a ./kiz start that finds no image all build through compose
        build = re.search(r"^    build:\n((?:      .*\n)+)", self.service("kiz-core"), re.M)
        self.assertIsNotNone(build)
        self.assertRegex(build.group(1), r"(?m)^      no_cache: true$")

    def test_a_package_list_that_cannot_be_read_stops_the_build(self):
        # plain apt-get update warns and goes on with the lists it has: the upgrade would then miss the fixes
        self.assertRegex(DOCKERFILE, r"(?m)^apt-get update --error-on=any$")


class DockerfileTest(unittest.TestCase):
    def test_the_base_is_distroless_and_pinned_by_digest(self):
        m = re.search(r"^DISTROLESS_IMAGE=(\S+)$", VERSIONS, re.M)
        self.assertIsNotNone(m, "versions.env names the distroless base")
        # distroless has no version tags: only a digest says which image it is
        self.assertRegex(m.group(1), r"^gcr\.io/distroless/cc-debian13@sha256:[0-9a-f]{64}$")
        self.assertRegex(final_stage(DOCKERFILE), r"^FROM \$\{DISTROLESS_IMAGE\}\n")

    def test_the_build_image_is_pinned_by_its_tag_and_digest(self):
        # the build stage's Python and Debian packages are copied into kiz-core, which reads kiz's secrets
        m = re.search(r"^PYTHON_IMAGE=(\S+)$", VERSIONS, re.M)
        self.assertRegex(m.group(1), r"^python:3\.14\.\d+-slim-trixie@sha256:[0-9a-f]{64}$")
        self.assertIn("\nFROM ${PYTHON_IMAGE} AS build\n", DOCKERFILE)   # the stage that is copied into kiz-core

    def test_the_defaults_in_the_dockerfile_are_the_versions_in_versions_env(self):
        # a build without --build-arg (a plain docker build) gets the same images as ./kiz update
        for name in ("PYTHON_IMAGE", "DISTROLESS_IMAGE"):
            pinned = re.search(rf"^{name}=(\S+)$", VERSIONS, re.M).group(1)
            self.assertIn(f"ARG {name}={pinned}\n", DOCKERFILE, name)

    def test_the_final_stage_runs_no_shell(self):
        last = final_stage(DOCKERFILE)
        for line in re.findall(r"^(?:RUN|ENTRYPOINT|CMD) .*$", last, re.M):
            self.assertRegex(line, r"^\w+ \[", f"exec form only (there is no /bin/sh): {line}")
        self.assertIn('RUN ["python", "-m", "kiz_core.image_check"]', last)   # a broken image fails the build
        self.assertIn("USER 10001:10001", last)        # the kiz user; kiz-state volumes made before are its

    def test_debians_security_fixes_still_come_in_at_build_time(self):
        build = DOCKERFILE[:DOCKERFILE.index(final_stage(DOCKERFILE))]
        self.assertIn("apt-get upgrade", build)
        for pkg in ("libc6", "libssl3t64", "zlib1g", "tzdata", "ca-certificates"):
            self.assertIn(pkg, build)
        self.assertIn("var/lib/dpkg/status.d", build)   # so the vulnerability scan still sees these packages

    def test_a_failing_package_listing_stops_the_build(self):
        # "dpkg -L p | while …" goes on when dpkg fails: the new package record would be written while the
        # old library stays, and the scan would check the wrong version (codex review, 2026-11-14)
        build = DOCKERFILE[:DOCKERFILE.index(final_stage(DOCKERFILE))]
        self.assertRegex(build, r"RUN bash -euo pipefail <<'SH'\n")
        self.assertIn('files="$(dpkg -L "$p")"', build)
        self.assertIn('deps="$(ldd "$so")"', build)
        for hidden in (r'dpkg -L "\$p" \|', r'\$\(ldd [^)]*\|', r'for p in \$packages; do dpkg -L'):
            self.assertNotRegex(build, hidden)

    def test_compose_builds_with_the_pinned_base(self):
        compose = (REPO / "compose.yaml").read_text()
        self.assertIn("DISTROLESS_IMAGE: ${DISTROLESS_IMAGE}", compose)

    def test_nothing_runs_a_shell_command_in_the_kiz_core_image(self):
        for path in [REPO / "kiz", *sorted((REPO / "scripts").glob("*.sh"))]:
            text = path.read_text()
            for line in text.splitlines():
                if "kiz/kiz-core:local" in line or re.search(r"(exec|run)\b.*\bkiz-(core|dashboard|bootstrap)\b", line):
                    self.assertNotRegex(line, r"--entrypoint (?!python\b)|\b(sh|bash) -c\b", f"{path.name}: {line}")


class ImageCheckTest(unittest.TestCase):
    def run_check(self, **env):
        return subprocess.run([sys.executable, "-m", "kiz_core.image_check"], capture_output=True, text=True,
                              cwd=REPO / "kiz-core", env={**os.environ, **env}, timeout=120)

    def test_passes_where_python_is_complete(self):
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")     # Debian's, as in the image
        if not bundle.is_file():
            missing(self, "Debian's CA bundle (/etc/ssl/certs/ca-certificates.crt)", "install ca-certificates (apt install ca-certificates)")
        r = self.run_check(SSL_CERT_FILE=str(bundle))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_fails_without_ca_certificates(self):
        # https to Teams, Slack, endoflife.date and Cloudflare Access would all fail at run time
        r = self.run_check(SSL_CERT_FILE="/nonexistent/ca.crt", SSL_CERT_DIR="/nonexistent")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CA certificates", r.stderr)

    def test_fails_without_time_zones(self):
        # heartbeat_time is read in the configured time zone
        r = self.run_check(PYTHONTZPATH="/nonexistent")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("time zone", r.stderr)

    def test_fails_when_an_extension_module_cannot_load(self):
        # e.g. _ssl without libssl: the error would only show when the first https request is made
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "_kiz_broken.cpython-314-x86_64-linux-gnu.so").write_bytes(b"not an ELF file")
            problems = image_check.extensions(Path(d))
        self.assertEqual(len(problems), 1)
        self.assertIn("_kiz_broken", problems[0])

    def test_every_kiz_module_is_imported(self):
        names = image_check.kiz_modules()
        for name in ("kiz_core.dashboard.server", "kiz_core.dashboard.access", "kiz_core.wazuh_retention",
                     "kiz_core.notify", "kiz_core.zabbix.bootstrap", "kiz_core.findings.build"):
            self.assertIn(name, names)
        with mock.patch.object(image_check.importlib, "import_module", side_effect=ImportError("no _ssl")):
            self.assertTrue(image_check.imports())


if __name__ == "__main__":
    unittest.main()

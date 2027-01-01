"""The lines a user runs as root on a target install Zabbix's and Wazuh's agents from their vendors' repositories.
What they install is checked against the vendors' signing keys, pinned by fingerprint in versions.env: a package
or a key swapped on the way (a mirror, a proxy, the vendor's site) would otherwise run as root on every target.

The keys here are the tests' own (samples), made with the real gpg; gpgv and gpg check them as on a target."""

import gzip
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ZABBIX = REPO / "scripts" / "zabbix-agent-setup.sh"
WAZUH = REPO / "scripts" / "wazuh-agent-setup.sh"
BASE = "https://repo.zabbix.com/zabbix/8.0/release/ubuntu"
DEB = "zabbix-release_latest_8.0+ubuntu24.04_all.deb"


def make_key(home: Path, name: str):
    """A signing key of the tests' own: (fingerprint, armored public key, binary public key)."""
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {**os.environ, "GNUPGHOME": str(home)}
    subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", f"{name} <{name}@example.invalid>",
                    "ed25519", "sign", "never"], env=env, check=True, capture_output=True)
    cols = subprocess.run(["gpg", "--with-colons", "--fingerprint", name], env=env, check=True,
                          capture_output=True, text=True).stdout
    fpr = next(l.split(":")[9] for l in cols.splitlines() if l.startswith("fpr:"))
    armored = subprocess.run(["gpg", "--armor", "--export", fpr], env=env, check=True, capture_output=True).stdout
    binary = subprocess.run(["gpg", "--export", fpr], env=env, check=True, capture_output=True).stdout
    return fpr, armored, binary


def clearsign(home: Path, fpr: str, text: bytes) -> bytes:
    env = {**os.environ, "GNUPGHOME": str(home)}
    return subprocess.run(["gpg", "--batch", "--local-user", fpr, "--clearsign"], input=text, env=env,
                          check=True, capture_output=True).stdout


class Keys:
    """Two keys made once: the vendor's (pinned) and another (an attacker's)."""
    _tmp = None

    @classmethod
    def get(cls):
        if cls._tmp is None:
            cls._tmp = tempfile.TemporaryDirectory()
            t = Path(cls._tmp.name)
            cls.vendor_home, cls.other_home = t / "vendor", t / "other"
            cls.vendor = make_key(cls.vendor_home, "vendor")
            cls.other = make_key(cls.other_home, "other")
            # a key that signs with a subkey of its own, as many vendors' do (its primary key is pinned)
            cls.sub_home = t / "sub"
            fpr = make_key(cls.sub_home, "sub")[0]
            env = {**os.environ, "GNUPGHOME": str(cls.sub_home)}
            subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-add-key", fpr, "ed25519", "sign", "never"],
                           env=env, check=True, capture_output=True)
            cols = subprocess.run(["gpg", "--with-colons", "--with-subkey-fingerprints", "--list-keys", fpr], env=env,
                                  check=True, capture_output=True, text=True).stdout
            cls.sub_signing = [l.split(":")[9] for l in cols.splitlines() if l.startswith("fpr:")][-1] + "!"
            cls.sub = (fpr, subprocess.run(["gpg", "--armor", "--export", fpr], env=env, check=True, capture_output=True).stdout,
                       subprocess.run(["gpg", "--export", fpr], env=env, check=True, capture_output=True).stdout)
        return cls


class RepositoryTest(unittest.TestCase):
    """A stand-in for the vendors' sites: curl answers from files, the package tools record their calls."""

    def setUp(self):
        self.k = Keys.get()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.site, self.bin, self.log, self.work = t / "site", t / "bin", t / "calls.log", t / "work"
        for d in (self.site, self.bin, self.work):
            d.mkdir()
        self.gnupg = t / "gnupg"                  # the target's root has its own (empty) GnuPG folder
        self.gnupg.mkdir(mode=0o700)
        # curl -o <file> <url>: the file the site has for that URL, or exit 22 (HTTP error) as curl -f does
        self.stub("curl", f'''out=""; url=""
while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
f="{self.site}/$(printf %s "$url" | sha256sum | cut -c1-16)"
[[ -f "$f" ]] || exit 22
if [[ -n "$out" ]]; then cp "$f" "$out"; else cat "$f"; fi''')

    def stub(self, name, body=""):
        f = self.bin / name
        f.write_text(f'#!{shutil.which("bash")}\necho "{name} $*" >> {self.log}\n{body}\n')
        f.chmod(0o755)

    def serve(self, url, data: bytes):
        (self.site / hashlib.sha256(url.encode()).hexdigest()[:16]).write_bytes(data)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def env(self, **more):
        return {"PATH": f"{self.bin}:{os.environ['PATH']}", "GNUPGHOME": str(self.gnupg), **more}


class ZabbixAptTest(RepositoryTest):
    """kiz_zabbix_apt_agent: Zabbix's release package (it adds Zabbix's repository and keys, with scripts run as
    root by dpkg) is installed only when its hash is in the package list Zabbix signed with the pinned key."""

    DEB_BYTES = b"!<arch>\nthe release package (sample)\n"

    def site_as_zabbix_s(self, signer=None, deb=None, packages_sum=None, listed=None, extra_unsigned=b"", package="zabbix-release",
                         signed_list=True, base=BASE, suite="noble", deb_name=DEB, served_gz=None, os_tag="ubuntu24.04"):
        signer = signer or (self.k.vendor_home, self.k.vendor[0])
        deb = self.DEB_BYTES if deb is None else deb
        listed = hashlib.sha256(self.DEB_BYTES).hexdigest() if listed is None else listed
        packages = (b"Package: zabbix-agent2\nVersion: 1:8.0.1-1\nSHA256: " + b"0" * 64 + b"\n\n"
                    b"Package: " + package.encode() + b"\nVersion: 2:8.0-1+ubuntu24.04\n"
                    b"Filename: pool/main/z/zabbix-release/zabbix-release_8.0-1+" + os_tag.encode() + b"_all.deb\n"
                    b"SHA256: " + listed.encode() + b"\n\n")
        gz = gzip.compress(packages, mtime=0)
        s = packages_sum or hashlib.sha256(gz).hexdigest()
        release = (b"Origin: Zabbix\nSuite: " + suite.encode() + b"\nSHA256:\n"
                   b" " + b"1" * 64 + b" 4029 main/binary-all/Packages\n")
        if signed_list:
            release += b" " + s.encode() + b" " + str(len(gz)).encode() + b" main/binary-all/Packages.gz\n"
        self.serve("https://repo.zabbix.com/zabbix-official-repo-apr2024.gpg", self.k.vendor[2] + self.k.other[2] + self.k.sub[2])
        self.serve(f"{base}/dists/{suite}/InRelease", clearsign(*signer, release) + extra_unsigned)
        self.serve(f"{base}/dists/{suite}/main/binary-all/Packages.gz", served_gz or gz)
        self.serve(f"{base}/pool/main/z/zabbix-release/{deb_name}", deb)
        return gz

    def run_it(self, fpr=None, installed="", os_=("ubuntu", "24.04", "noble")):
        self.stub("dpkg-query", f"echo '{installed}'")
        self.stub("dpkg", 'if [[ "$1" == -i ]]; then sha256sum "$2" >> ' + f'{self.log}; fi')
        self.stub("apt-get")
        self.stub("apt-mark")
        self.stub("apt-cache", "echo ' zabbix-agent2 | 1:8.0.1-1+ubuntu24.04 | https://repo.zabbix.com/zabbix/8.0/release/ubuntu noble/main amd64 Packages'")
        return subprocess.run(["bash", "-c", f'source "$1"; kiz_zabbix_apt_agent 8.0.1 8.0 {" ".join(os_)} "$2" "$3"', "-",
                               str(ZABBIX), str(self.work), fpr or self.k.vendor[0]],
                              capture_output=True, text=True, env=self.env(), stdin=subprocess.DEVNULL, timeout=60)

    def installed_release(self):
        return [c for c in self.calls() if c.startswith("dpkg -i")]

    def test_the_release_package_zabbix_signed_is_installed_then_the_agent(self):
        self.site_as_zabbix_s()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertEqual(len(self.installed_release()), 1)
        self.assertIn(hashlib.sha256(self.DEB_BYTES).hexdigest(), "\n".join(calls))   # the bytes that were checked
        install = next(i for i, c in enumerate(calls) if c.startswith("apt-get install "))
        self.assertLess(calls.index(self.installed_release()[0]), install)
        self.assertIn("apt-get install -y -q --allow-change-held-packages --allow-downgrades zabbix-agent2=1:8.0.1-1+ubuntu24.04", calls)

    def refused(self, r, why):
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.installed_release(), [])
        self.assertFalse([c for c in self.calls() if c.startswith(("apt-get install", "apt-mark"))], self.calls())
        self.assertIn("nothing was installed", r.stderr)
        self.assertIn(why, r.stderr)

    def test_a_list_signed_by_another_key_installs_nothing(self):
        # the other key is in the key file too (an attacker who swaps the file adds theirs): the signer decides
        self.site_as_zabbix_s(signer=(self.k.other_home, self.k.other[0]))
        self.refused(self.run_it(), "not signed by Zabbix's key")

    def test_a_release_package_that_is_not_in_the_signed_list_installs_nothing(self):
        self.site_as_zabbix_s(deb=b"!<arch>\nanother package\n")
        self.refused(self.run_it(), "not in the package list")

    def test_a_package_list_that_does_not_match_its_signed_hash_installs_nothing(self):
        self.site_as_zabbix_s(packages_sum="2" * 64)
        self.refused(self.run_it(), "not in the package list")

    def test_lines_added_after_the_signature_are_not_read(self):
        # a clear-signed file can carry text after its signature: only what was signed is read. Here the signed part
        # names no Packages.gz at all, and the text after it names the served one, which lists the evil package.
        other = gzip.compress(b"Package: zabbix-release\nSHA256: " + hashlib.sha256(b"evil").hexdigest().encode() + b"\n", mtime=0)
        self.site_as_zabbix_s(deb=b"evil", signed_list=False, served_gz=other,
                              extra_unsigned=b"\nSHA256:\n " + hashlib.sha256(other).hexdigest().encode()
                              + b" " + str(len(other)).encode() + b" main/binary-all/Packages.gz\n")
        self.refused(self.run_it(), "not in the package list")

    def test_the_release_package_of_another_os_installs_nothing(self):
        # Zabbix signed it, but for Debian 12: its repository file would point this Ubuntu at Debian's packages
        self.site_as_zabbix_s(os_tag="debian12")
        self.refused(self.run_it(), "not in the package list")

    def test_a_hash_listed_for_another_package_installs_nothing(self):
        self.site_as_zabbix_s(package="zabbix-agent2")
        self.refused(self.run_it(), "not in the package list")

    def test_a_list_signed_by_a_subkey_of_the_pinned_key_is_taken(self):
        self.site_as_zabbix_s(signer=(self.k.sub_home, self.k.sub_signing))
        r = self.run_it(fpr=self.k.sub[0])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.installed_release()), 1)

    def test_debian_s_repository_of_its_release_is_checked_the_same_way(self):
        base = "https://repo.zabbix.com/zabbix/8.0/release/debian"
        self.site_as_zabbix_s(base=base, suite="bookworm", deb_name="zabbix-release_latest_8.0+debian12_all.deb", os_tag="debian12")
        r = self.run_it(os_=("debian", "12", "bookworm"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.installed_release()), 1)
        self.assertIn(f"curl -fsSL --max-time 120 -o {self.work}/InRelease {base}/dists/bookworm/InRelease", self.calls())

    def test_a_site_that_cannot_be_reached_installs_nothing(self):
        self.refused(self.run_it(), "could not download")

    def test_a_fingerprint_that_is_not_one_is_refused_before_anything_is_downloaded(self):
        self.site_as_zabbix_s()
        r = self.run_it(fpr="ABCD")
        self.refused(r, "ZABBIX_REPO_KEY_FPR")
        self.assertFalse([c for c in self.calls() if c.startswith("curl")])

    def test_the_agent_of_the_pinned_version_is_held_and_nothing_downloaded(self):
        self.site_as_zabbix_s()
        r = self.run_it(installed="1:8.0.1-1+ubuntu24.04")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith(("curl", "dpkg -i", "apt-get"))], self.calls())
        self.assertIn("apt-mark hold zabbix-agent2", self.calls())


class ZabbixRpmTest(RepositoryTest):
    """kiz_zabbix_rpm_agent: on dnf/yum, the release package is installed only when rpm finds Zabbix's signature
    on it, made with the key whose fingerprint is pinned."""

    URL = "https://repo.zabbix.com/zabbix/8.0/release/rhel/9/noarch/zabbix-release-latest-8.0.el9.noarch.rpm"
    KEY = "https://repo.zabbix.com/RPM-GPG-KEY-ZABBIX-B5333005"

    def run_it(self, key=None, signed=True, fpr=None, package="zabbix-release 8.0 2.el9"):
        self.serve(self.KEY, key if key is not None else self.k.vendor[1])
        self.serve(self.URL, b"the release rpm (sample)")
        st = Path(self.tmp.name) / "state"
        st.mkdir(exist_ok=True)
        # rpmkeys: --dbpath <folder> keeps the keys imported there; -K is OK when the package's signer (SIGNER, the
        # vendor's key unless a test says) is among them
        signer = self.k.other[0] if signed is False else self.k.vendor[0]
        self.stub("rpmkeys", f'''db="{st}/system"; [[ "$1" == --dbpath ]] && {{ db="$2"; shift 2; }}
mkdir -p "$db"
case "$1" in
  --import) gpg --batch --show-keys --with-colons "$2" | awk -F: '$1 == "fpr" {{print $10}}' >> "$db/keys" ;;
  -K) if grep -qx {signer} "$db/keys" 2>/dev/null; then echo "$2: digests signatures OK"; else echo "$2: digests SIGNATURES NOT OK"; fi ;;
esac''')
        self.stub("rpm", f'''case "$*" in
  "-q "*zabbix-agent2) [[ -s {st}/agent ]] || exit 1; [[ "$*" == *VERSION* ]] && cat {st}/agent; exit 0 ;;
  "-q "*zabbix-release) exit 1 ;;
  "-qp "*) echo "{package}" ;;
esac''')
        self.stub("dnf", f'v="${{@: -1}}"; printf %s "${{v#zabbix-agent2-}}" > {st}/agent')
        return subprocess.run(["bash", "-c", f'source "$1"; kiz_zabbix_rpm_agent "$2" 8.0.1 8.0 9 {self.work}/zabbix.repo "$3"',
                               "-", str(ZABBIX), str(self.bin / "dnf"), fpr or self.k.vendor[0]],
                              capture_output=True, text=True, env=self.env(), stdin=subprocess.DEVNULL, timeout=60)

    def upgraded(self):
        return [c for c in self.calls() if c.startswith("rpm -Uvh")]

    def test_the_release_package_with_zabbix_s_signature_is_installed(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        [up] = self.upgraded()
        self.assertNotIn("https://", up)                      # the file that was checked, not the URL again
        calls = self.calls()
        self.assertLess(next(i for i, c in enumerate(calls) if " -K " in c), calls.index(up))
        self.assertIn("dnf install -y -q --disableexcludes=zabbix zabbix-agent2-8.0.1", calls)

    def refused(self, r, why):
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.upgraded(), [])
        self.assertFalse([c for c in self.calls() if c.startswith("dnf")], self.calls())
        self.assertIn("nothing was installed", r.stderr)
        self.assertIn(why, r.stderr)

    def test_a_key_that_is_not_zabbix_s_is_not_imported(self):
        r = self.run_it(key=self.k.other[1])
        self.refused(r, "not Zabbix's key")
        self.assertFalse([c for c in self.calls() if c.startswith("rpmkeys --import")])

    def test_a_key_file_with_a_second_key_is_not_imported(self):
        r = self.run_it(key=self.k.vendor[1] + self.k.other[1])
        self.refused(r, "not Zabbix's key")
        self.assertFalse([c for c in self.calls() if c.startswith("rpmkeys --import")])

    def test_a_package_without_zabbix_s_signature_is_not_installed(self):
        self.refused(self.run_it(signed=False), "not signed by Zabbix's key")

    def test_a_package_signed_by_another_key_rpm_trusts_is_not_installed(self):
        # rpm takes a signature by any key in its database (the OS's own, a third party's): here the system's has
        # the signer's key, and the check is made with Zabbix's key alone
        st = Path(self.tmp.name) / "state" / "system"
        st.mkdir(parents=True)
        (st / "keys").write_text(self.k.other[0] + "\n")
        self.refused(self.run_it(signed=False), "not signed by Zabbix's key")

    def test_the_file_rpm_checked_is_the_one_installed_and_zabbix_s_key_is_imported_only_then(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        check = next(i for i, c in enumerate(calls) if c.startswith("rpmkeys --dbpath") and " -K " in c)
        self.assertEqual(self.upgraded()[0].split()[-1], calls[check].split()[-1])
        system_import = [i for i, c in enumerate(calls) if c.startswith("rpmkeys --import")]
        self.assertEqual(len(system_import), 1)
        self.assertGreater(system_import[0], check)

    def test_another_series_or_another_rhel_s_release_package_is_not_installed(self):
        for package in ("zabbix-release 7.0 1.el9", "zabbix-release 8.0 2.el8", "zabbix-agent2 8.0 2.el9", ""):
            with self.subTest(package=package):
                self.log.unlink(missing_ok=True)
                self.refused(self.run_it(package=package), "not Zabbix's release package of 8.0 for RHEL 9")


class WazuhKeyTest(RepositoryTest):
    """kiz_wazuh_setup fetches Wazuh's key and checks its fingerprint before it changes anything on the server."""

    KEY = "https://packages.wazuh.com/key/GPG-KEY-WAZUH"
    OLD = "001 app01 any " + "ff" * 32
    NEW = "003 app01 any " + "0123456789abcdef" * 4

    def setUp(self):
        super().setUp()
        self.root = Path(self.tmp.name) / "root"
        self.etc = self.root / "var/ossec/etc"
        self.etc.mkdir(parents=True)
        for d in ("usr/share/keyrings", "etc/apt/sources.list.d", "etc/yum.repos.d", "etc/pki/rpm-gpg"):
            (self.root / d).mkdir(parents=True)
        from tests.test_kiz_cli import WazuhAgentKeyTest
        self.conf = WazuhAgentKeyTest.PACKAGE
        (self.etc / "ossec.conf").write_text(self.conf)
        (self.etc / "client.keys").write_text(self.OLD + "\n")
        (self.etc / "local_internal_options.conf").write_text("")
        # dpkg-query -W -f='${Status} ${Version}' (kiz_wazuh_installed)
        self.stub("dpkg-query", 'echo "install ok installed 4.14.8-1"')
        for tool in ("apt-get", "apt-mark", "getent", "systemctl", "uname"):
            self.stub(tool)

    def run_it(self, key=None, fpr=None, rpm=False, installed="4.14.8-1"):
        if key is not None:
            self.serve(self.KEY, key)
        path = f"{self.bin}:{os.environ['PATH']}"
        if rpm:   # a dnf server: no apt-get. The system's tools, but apt's, through links in a folder of their own
            (self.bin / "apt-get").unlink()
            (self.bin / "dpkg-query").unlink()
            sysbin = Path(self.tmp.name) / "sysbin"
            sysbin.mkdir(exist_ok=True)
            for d in os.environ["PATH"].split(":"):
                for f in (Path(d).iterdir() if Path(d).is_dir() else ()):
                    if f.name not in ("apt-get", "dpkg-query", "apt-mark") and not (sysbin / f.name).exists():
                        (sysbin / f.name).symlink_to(f)
            path = f"{self.bin}:{sysbin}"
            self.stub("rpm", f'case "$*" in "-q "*) echo {installed} ;; esac')
            self.stub("dnf")
        import base64
        gz = lambda f: base64.b64encode(gzip.compress((REPO / f).read_bytes())).decode()
        line = {"BETTERLEAKS_VERSION": "1.9.0", "BETTERLEAKS_SHA256_LINUX_X64": "a" * 64,
                "BETTERLEAKS_SHA256_LINUX_ARM64": "b" * 64, "KIZ_AGENT_GZ": gz("scripts/kiz-agent"),
                "KIZ_BL_CONFIG_GZ": gz("config/betterleaks.toml")}
        return subprocess.run(["bash", "-c", 'source "$1"; kiz_wazuh_setup "$2" "$3"', "-", str(WAZUH), str(self.root), self.NEW],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                              env={"PATH": path, "GNUPGHOME": str(self.gnupg), "WAZUH_VERSION": "4.14.9",
                                   "WAZUH_MANAGER": "10.0.0.5", "WAZUH_AGENT_NAME": "app01",
                                   "WAZUH_REPO_KEY_FPR": fpr or self.k.vendor[0],
                                   "KIZ_OWNER_UID": str(os.getuid()), **line})

    def unchanged(self, r, why):
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing was changed", r.stderr)
        self.assertIn(why, r.stderr)
        self.assertEqual((self.etc / "client.keys").read_text(), self.OLD + "\n")
        self.assertEqual((self.etc / "ossec.conf").read_text(), self.conf)
        self.assertEqual((self.etc / "local_internal_options.conf").read_text(), "")
        self.assertFalse((self.root / "opt/kiz-agent").exists())
        self.assertFalse((self.root / "etc/yum.repos.d/wazuh.repo").exists())
        self.assertFalse((self.root / "etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH").exists())
        self.assertFalse((self.root / "usr/share/keyrings/wazuh.gpg").exists())
        self.assertFalse((self.root / "etc/apt/sources.list.d/wazuh.list").exists())
        self.assertFalse([c for c in self.calls() if c.startswith(("apt-get", "apt-mark", "dnf", "rpm --import", "systemctl"))],
                         self.calls())

    def test_wazuh_s_key_goes_where_apt_reads_it(self):
        r = self.run_it(key=self.k.vendor[1])
        self.assertEqual(r.returncode, 0, r.stderr)
        keyring = (self.root / "usr/share/keyrings/wazuh.gpg").read_bytes()
        self.assertEqual(keyring, self.k.vendor[2])                     # the checked key, as a binary keyring
        self.assertIn("signed-by=/usr/share/keyrings/wazuh.gpg", (self.root / "etc/apt/sources.list.d/wazuh.list").read_text())
        self.assertIn("apt-get install -y -q --allow-change-held-packages --allow-downgrades wazuh-agent=4.14.9-1", self.calls())

    def test_a_server_without_wazuh_gets_the_checked_key_too(self):
        self.stub("dpkg-query", "exit 1")                          # nothing installed yet
        (self.etc / "ossec.conf").unlink()
        (self.etc / "client.keys").unlink()
        r = self.run_it(key=self.k.other[1])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not Wazuh's key", r.stderr)
        self.assertFalse((self.root / "usr/share/keyrings/wazuh.gpg").exists())
        self.assertFalse([c for c in self.calls() if c.startswith(("apt-get", "systemctl"))], self.calls())

    def test_the_pinned_version_with_the_checked_keyring_downloads_no_key(self):
        self.stub("dpkg-query", 'echo "install ok installed 4.14.9-1"')
        (self.root / "usr/share/keyrings/wazuh.gpg").write_bytes(self.k.vendor[2])
        r = self.run_it(key=self.k.other[1])                        # a swapped key does not matter: none is needed
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([c for c in self.calls() if "GPG-KEY-WAZUH" in c], self.calls())

    def test_a_keyring_an_older_line_left_unchecked_is_replaced_by_the_checked_key(self):
        self.stub("dpkg-query", 'echo "install ok installed 4.14.9-1"')
        for before in (self.k.other[2], self.k.vendor[2] + self.k.other[2], None):
            with self.subTest(before=before and len(before)):
                kr = self.root / "usr/share/keyrings/wazuh.gpg"
                kr.unlink(missing_ok=True)
                if before:
                    kr.write_bytes(before)
                r = self.run_it(key=self.k.vendor[1])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(kr.read_bytes(), self.k.vendor[2])
                self.assertIn("now the checked ones", r.stdout)

    def test_dnf_s_gpgkey_url_an_older_line_left_is_replaced_by_the_checked_file(self):
        (self.root / "etc/yum.repos.d/wazuh.repo").write_text(
            "[wazuh]\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\n"
            "baseurl=https://packages.wazuh.com/4.x/yum/\nexclude=wazuh-agent\n")
        r = self.run_it(key=self.k.vendor[1], rpm=True, installed="4.14.9-1")
        self.assertEqual(r.returncode, 0, r.stderr)
        repo = (self.root / "etc/yum.repos.d/wazuh.repo").read_text()
        self.assertIn("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH\n", repo)
        self.assertIn("exclude=wazuh-agent\n", repo)                  # still never newer than the manager
        self.assertFalse([c for c in self.calls() if c.startswith("dnf")], self.calls())

    def test_another_key_changes_nothing(self):
        self.unchanged(self.run_it(key=self.k.other[1]), "not Wazuh's key")

    def test_a_key_file_with_a_second_key_changes_nothing(self):
        self.unchanged(self.run_it(key=self.k.vendor[1] + self.k.other[1]), "not Wazuh's key")

    def test_a_key_that_cannot_be_downloaded_changes_nothing(self):
        self.unchanged(self.run_it(), "could not download")

    def test_a_line_without_the_fingerprint_changes_nothing(self):
        self.unchanged(self.run_it(key=self.k.vendor[1], fpr="none"), "WAZUH_REPO_KEY_FPR")

    def test_dnf_reads_the_checked_key_from_a_file_not_the_url(self):
        r = self.run_it(key=self.k.vendor[1], rpm=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        repo = (self.root / "etc/yum.repos.d/wazuh.repo").read_text()
        self.assertIn("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH\n", repo)
        self.assertNotIn("gpgkey=https", repo)
        self.assertEqual((self.root / "etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH").read_bytes(), self.k.vendor[1])   # the checked file
        self.assertIn(f"rpm --import {self.root}/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH", self.calls())

    def test_dnf_with_another_key_changes_nothing(self):
        self.unchanged(self.run_it(key=self.k.other[1], rpm=True), "not Wazuh's key")


class PinnedFingerprintsTest(unittest.TestCase):
    """versions.env pins the vendors' signing keys. The lines carry them: tests/test_kiz_cli.py checks the lines
    ./kiz scan prints for a target, and the one for kiz server's own agent (InstallHostAgentTest)."""

    def test_versions_pin_the_signing_keys_of_zabbix_and_wazuh(self):
        v = (REPO / "versions.env").read_text()
        self.assertRegex(v, r"\nZABBIX_REPO_KEY_FPR=4C3D6F2CC75F5146754FC374D913219AB5333005\n")
        self.assertRegex(v, r"\nWAZUH_REPO_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145\n")


if __name__ == "__main__":
    unittest.main()

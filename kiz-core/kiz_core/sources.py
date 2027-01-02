"""Where a card's steps come from. A step takes its words and commands from the tool's own documents; a command no
document gives is kiz's own, run in a container before it is shown (KIZ), and the card says which."""
from __future__ import annotations

import unicodedata

Source = tuple[str, str]   # (the name the card shows, the page's URL; "" for kiz's own)

KIZ: Source = ("kiz が作成（コンテナで動作を確認）", "")

_WAZUH = "https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/sca"
WAZUH: Source = ("Wazuh の検査の定義", "https://github.com/wazuh/wazuh/tree/v4.14.10/ruleset/sca")
_BENCHMARKS = (("Ubuntu Linux 24.04", "ubuntu/cis_ubuntu24-04"), ("Ubuntu Linux 22.04", "ubuntu/cis_ubuntu22-04"),
               ("Debian Linux 12", "debian/cis_debian12"), ("Amazon Linux 2023", "amazon/cis_amazon_linux_2023"),
               ("Red Hat Enterprise Linux 9", "rhel/9/cis_rhel9_linux"))


def benchmark(policy: str) -> Source:
    """Wazuh's definition of the benchmark a server failed (the folder of them all for one not listed here)."""
    return next(((f"Wazuh の検査の定義（{os}）", f"{_WAZUH}/{page}.yml") for os, page in _BENCHMARKS if os in policy), WAZUH)


COMPLIANCE: Source = ("ComplianceAsCode", "https://github.com/ComplianceAsCode/content/blob/v0.1.83/linux_os/guide/system/accounts/"
                      "accounts-restrictions/password_storage/no_empty_passwords_etc_shadow/bash/shared.sh")
UBUNTU_SSH: Source = ("Ubuntu の文書", "https://ubuntu.com/server/docs/how-to/security/openssh-server/")
UBUNTU_RELEASE: Source = ("Ubuntu の文書", "https://documentation.ubuntu.com/server/how-to/software/upgrade-your-release/")
APT_GET: Source = ("apt-get の文書", "https://manpages.ubuntu.com/manpages/noble/en/man8/apt-get.8.html")
NEEDRESTART: Source = ("needrestart の文書", "https://manpages.ubuntu.com/manpages/noble/en/man1/needrestart.1.html")
YUM_AL2: Source = ("AWS の文書", "https://docs.aws.amazon.com/linux/al2/ug/install-updates.html")
NEEDS_RESTARTING: Source = ("needs-restarting の文書", "https://man7.org/linux/man-pages/man1/needs-restarting.1.html")
DNF_NEEDS_RESTARTING: Source = ("DNF の文書", "https://dnf-plugins-core.readthedocs.io/en/latest/needs_restarting.html")
DNF: Source = ("DNF の文書", "https://dnf.readthedocs.io/en/latest/command_ref.html")
AL2023: Source = ("AWS の文書", "https://docs.aws.amazon.com/linux/al2023/ug/managing-repos-os-updates.html")

BUNDLER: Source = ("Bundler の文書", "https://bundler.io/man/bundle-update.1.html")
NPM: Source = ("npm の文書", "https://docs.npmjs.com/cli/v11/commands/npm-install")
NPM_OVERRIDES: Source = ("npm の文書", "https://docs.npmjs.com/cli/v11/configuring-npm/package-json#overrides")
PNPM: Source = ("pnpm の文書", "https://pnpm.io/cli/update")
PNPM_OVERRIDES: Source = ("pnpm の文書", "https://pnpm.io/settings#overrides")
YARN: Source = ("Yarn の文書", "https://yarnpkg.com/cli/up")
YARN1: Source = ("Yarn 1 の文書", "https://classic.yarnpkg.com/en/docs/cli/upgrade")
YARN_RESOLUTIONS: Source = ("Yarn の文書", "https://yarnpkg.com/configuration/manifest#resolutions")
PIP: Source = ("pip の文書", "https://pip.pypa.io/en/stable/user_guide/#requirements-files")
PIPENV: Source = ("Pipenv の文書", "https://pipenv.pypa.io/en/latest/commands.html")
POETRY: Source = ("Poetry の文書", "https://python-poetry.org/docs/cli/#add")
POETRY_UPDATE: Source = ("Poetry の文書", "https://python-poetry.org/docs/cli/#update")
GO: Source = ("Go の文書", "https://go.dev/doc/modules/managing-dependencies")
COMPOSER: Source = ("Composer の文書", "https://getcomposer.org/doc/03-cli.md#update-u-upgrade")
RAILS: Source = ("Rails の文書", "https://guides.rubyonrails.org/upgrading_ruby_on_rails.html")
NODE: Source = ("Node.js の文書", "https://nodejs.org/en/about/previous-releases")

_AWS = "https://docs.aws.amazon.com"
LAMBDA: Source = ("AWS の文書", f"{_AWS}/cli/latest/reference/lambda/update-function-configuration.html")
RDS: Source = ("AWS の文書", f"{_AWS}/AmazonRDS/latest/UserGuide/USER_UpgradeDBInstance.Upgrading.html")
AURORA_MYSQL: Source = ("AWS の文書", f"{_AWS}/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Upgrading.Procedure.html")
AURORA_POSTGRES: Source = ("AWS の文書", f"{_AWS}/AmazonRDS/latest/AuroraUserGuide/USER_UpgradeDBInstance.PostgreSQL.MajorVersion.html")
BEANSTALK: Source = ("AWS の文書", f"{_AWS}/elasticbeanstalk/latest/dg/using-features.platform.upgrade.html")
DOCKER_BUILD: Source = ("Docker の文書", "https://docs.docker.com/reference/cli/docker/compose/build/")
DOCKER_PULL: Source = ("Docker の文書", "https://docs.docker.com/reference/cli/docker/image/pull/")
DOCKER_PRUNE: Source = ("Docker の文書", "https://docs.docker.com/reference/cli/docker/image/prune/")
JOURNALCTL: Source = ("systemd の文書", "https://www.freedesktop.org/software/systemd/man/latest/journalctl.html")
DF_EN: Source = ("df manual", "https://manpages.ubuntu.com/manpages/noble/en/man1/df.1.html")
DF: Source = ("df の文書", "https://manpages.ubuntu.com/manpages/noble/en/man1/df.1.html")
DOCKER_STATS: Source = ("Docker の文書", "https://docs.docker.com/reference/cli/docker/container/stats/")
SYSTEMCTL: Source = ("systemd の文書", "https://manpages.ubuntu.com/manpages/noble/en/man1/systemctl.1.html")
REBOOT: Source = ("systemd の文書", "https://manpages.ubuntu.com/manpages/noble/en/man8/reboot.8.html")
ZABBIX_AGENT: Source = ("Zabbix の文書", "https://www.zabbix.com/documentation/8.0/en/manual/concepts/agent2")
NPM_TEST: Source = ("npm の文書", "https://docs.npmjs.com/cli/v11/commands/npm-test")
RAILS_TEST: Source = ("Rails の文書", "https://guides.rubyonrails.org/testing.html")
FILTER_REPO: Source = ("git-filter-repo の文書", "https://github.com/newren/git-filter-repo/blob/main/INSTALL.md")
GITHUB_SECRET: Source = ("GitHub の文書", "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
                         "removing-sensitive-data-from-a-repository")


def shown(source: Source) -> dict:
    """A source as a step keeps it, for the page."""
    return {"name": source[0], "url": source[1]}


def step(text: str, cmd: str = "", source: Source | None = None, many: str = "") -> dict:
    """One step of a card; source: where its words or command come from (none: plain advice, or ./kiz itself); many:
    the words for a row of places that differ in what text names (a version)."""
    return {"text": text, "cmd": cmd, **({"textMany": many} if many else {}),
            **({"source": shown(source)} if source else {})}


def printable(text: str) -> bool:
    """No control, format or surrogate character: what a terminal shows as it is, and a shell reads as typed. In a
    pasted command \\x03 drops the line so far, quotes and all, and what follows runs as a command of its own."""
    return not any(unicodedata.category(c)[0] == "C" for c in text)


REBOOT_STEPS = [step("止めても困らない時間帯を決めます（バッチの実行時間を避けます）。"),
                step("再起動します。", "sudo reboot", REBOOT),
                step("新しいカーネルで動いていることを確かめます。", "uname -r", KIZ)]

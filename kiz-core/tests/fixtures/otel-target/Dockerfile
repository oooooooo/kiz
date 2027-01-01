# A target server for kiz-core/tests/test_otel_agent_setup.py and the other tests of what runs on a target: Ubuntu with
# systemd as its first process, and what a server has that the minimal image lacks (curl and its certificates, gnupg and lsb-release, which the Wazuh agent needs).
# kiz-core/tests/test_scan_install.py logs in to it over ssh and uses its sudo: the ssh server is installed but not
# started (the other tests check that nothing listens), and the user "admin" gets the test's key and sudoers there.
ARG IMAGE
FROM ${IMAGE}
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      systemd systemd-sysv curl ca-certificates logrotate openssh-server sudo gnupg lsb-release && rm -rf /var/lib/apt/lists/* \
    && systemctl disable ssh.service ssh.socket \
    && useradd -m -s /bin/bash admin && install -d -m 700 -o admin -g admin /home/admin/.ssh
CMD ["/sbin/init"]

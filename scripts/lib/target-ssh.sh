# shellcheck shell=bash
# kiz's own ssh connection to a target (docs/decisions.md 75.): source it, do not run it.
#   kiz_ssh_open <host> <socket>      log in once; the scan's reads and the agents' setup all go through it
#   kiz_ssh <socket> <host> <cmd...>  a command on <host> through that connection only
#   kiz_ssh_close <socket> <host>
# The user's ~/.ssh/config gives the address, user, jump host, keys and known_hosts files. kiz turns off what would
# hand this PC's powers to the target (agent, X11 and port forwarding), a terminal, the user's own multiplexed
# connections, a RemoteCommand or LocalCommand, and taking a host key that is not known yet (accept-new) or changed.
KIZ_SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes
  -o RemoteCommand=none -o PermitLocalCommand=no -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -T)

kiz_ssh_open() {
  ssh "${KIZ_SSH_OPTS[@]}" -o ControlMaster=yes -o "ControlPath=$2" -o ControlPersist=no -f -N -- "$1"
}
# kiz_ssh_argv <socket> <host>: that command in the array KIZ_SSH_ARGV (ssh, its options and the host), for a caller
# that runs it in the background: "${KIZ_SSH_ARGV[@]}" <cmd> & makes $! ssh itself, which a function's subshell is not.
# ProxyCommand=false: should kiz's connection be gone, ssh would open a new one (one kiz did not check); this one fails
kiz_ssh_argv() {
  KIZ_SSH_ARGV=(ssh "${KIZ_SSH_OPTS[@]}" -o ControlMaster=no -o "ControlPath=$1" -o ProxyCommand=false -- "$2")
}
kiz_ssh() {
  kiz_ssh_argv "$1" "$2"
  shift 2
  "${KIZ_SSH_ARGV[@]}" "$@"
}
kiz_ssh_close() {
  [[ -S "$1" ]] || return 0
  ssh -o "ControlPath=$1" -O exit -- "$2" > /dev/null 2>&1 || true
}

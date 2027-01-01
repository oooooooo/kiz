# shellcheck shell=bash
# The kiz server this PC manages (docs/decisions.md 75.): source it, do not run it.
#   kiz_server_name   KIZ_SERVER, else the one name in .kiz-server, on stdout; nothing when neither names one.
#                     1, with why on stderr, when .kiz-server holds more than one word (two lines once joined two
#                     names into one: each of kiz's commands must reach the same kiz server) or a name ssh would take
#                     for an option ('-')
kiz_server_name() {
  local name="${KIZ_SERVER:-}" words
  if [[ -z "$name" && -f .kiz-server ]]; then
    # a NUL, which bash would drop from the name and join what is on both sides of it
    if [[ -n "$(tr -cd '\000' < .kiz-server | tr '\000' x)" ]]; then
      echo "kiz: .kiz-server holds a NUL byte, so it is no ssh name: write only kiz server's ssh name in it (echo <ssh name> > .kiz-server)." >&2
      return 1
    fi
    words="$(awk '{n += NF} END {print n + 0}' .kiz-server)" || words=""
    if [[ "$words" != 0 && "$words" != 1 ]]; then
      echo "kiz: .kiz-server holds ${words:-unreadable} words, not one kiz server's ssh name: write only that name in it (echo <ssh name> > .kiz-server)." >&2
      return 1
    fi
    name="$(awk '{for (i = 1; i <= NF; i++) w = $i} END {print w}' .kiz-server)"
  fi
  if [[ "$name" == *[[:space:][:cntrl:]]* ]]; then
    echo "kiz: the kiz server's name holds a space or a control character, so it is no ssh name: write only that name in .kiz-server (echo <ssh name> > .kiz-server)." >&2
    return 1
  fi
  if [[ "$name" == -* ]]; then
    echo "kiz: the server name must not start with '-': $name" >&2
    return 1
  fi
  printf '%s' "$name"
}

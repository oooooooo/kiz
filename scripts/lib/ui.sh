# shellcheck shell=bash
# Shared terminal output for kiz scripts: source it, do not run it.
#   source scripts/lib/ui.sh
#
# Colors say how much a line matters; the words still say it too (never color alone):
#   blue   ==> a step          green  done / ready          cyan   a command or URL to use
#   yellow do not miss this, and the part of a command the user types (<...>)
#   red    must be fixed       dim    background
# Colors only on a terminal, so logs stay plain. NO_COLOR (https://no-color.org) turns them off,
# CLICOLOR_FORCE=1 turns them on (also used by the tests).

_kiz_color() {  # _kiz_color <fd>: 0 when that output gets colors
  [[ -z "${NO_COLOR:-}" ]] && { [[ "${CLICOLOR_FORCE:-}" == 1 ]] || [[ -t "$1" ]]; }
}
_KIZ_C1=0 _KIZ_C2=0
_kiz_color 1 && _KIZ_C1=1
_kiz_color 2 && _KIZ_C2=1

# paint <code> <text...>: for stdout. Use paint_err for text that goes to stderr.
paint()     { if (( _KIZ_C1 )); then printf '\033[%sm%s\033[0m' "$1" "${*:2}"; else printf '%s' "${*:2}"; fi; }
paint_err() { if (( _KIZ_C2 )); then printf '\033[%sm%s\033[0m' "$1" "${*:2}"; else printf '%s' "${*:2}"; fi; }
blue()   { paint '1;34' "$@"; }
green()  { paint '1;32' "$@"; }
yellow() { paint '1;33' "$@"; }
red()    { paint '1;31' "$@"; }
cyan()   { paint 36 "$@"; }
dim()    { paint 2 "$@"; }
bold()   { paint 1 "$@"; }

say()  { printf '%s %s\n' "$(blue '==>')" "$*"; }
warn() { printf '%s %s\n' "$(paint_err '1;33' 'WARN:')" "$*" >&2; }
die()  { printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "$*" >&2; exit 1; }

# no_control <text>: text from a target, without what a terminal would act on: C0 but tab and newline, DEL, and C1 as
# UTF-8 writes it (last, and until none is left: what stays may join into another)
no_control() {
  printf '%s' "$1" | LC_ALL=C sed $'s/[\x01-\x08\x0b-\x1f\x7f]//g\n:a\ns/\xc2[\x80-\x9f]//g\nta'
}

# A command to copy, on its own indented line, cyan. The part the user types (<...>) is yellow, and
# fill_* below it says what to type there: no command leaves the user guessing what "<...>" means.
#   cmd_err "./kiz scan app01 <folder>"
#   fill_err "<folder>" "a folder on app01 that holds your programs, e.g. /srv/app"
_kiz_cmd() {   # _kiz_cmd <color on?> <command>
  if (( $1 )); then
    printf '      \033[36m%s\033[0m\n' "$(printf '%s' "$2" | sed -E $'s/(<[^>]+>)/\033[1;33m\\1\033[0;36m/g')"
  else
    printf '      %s\n' "$2"
  fi
}
_kiz_fill() {  # _kiz_fill <color on?> <placeholder> <what to type>
  if (( $1 )); then printf '        \033[1;33m%s\033[0m: %s\n' "$2" "$3"; else printf '        %s: %s\n' "$2" "$3"; fi
}
cmd_out()  { _kiz_cmd "$_KIZ_C1" "$1"; }
cmd_err()  { _kiz_cmd "$_KIZ_C2" "$1" >&2; }
fill_out() { _kiz_fill "$_KIZ_C1" "$1" "$2"; }
fill_err() { _kiz_fill "$_KIZ_C2" "$1" "$2" >&2; }

# An error or a warning that has a next step: what happened, then the command on its own line.
#   die_cmd "kiz is not installed here yet." "./kiz install"
#   die_cmd "no kiz server set." "echo <ssh name> > .kiz-server" "<ssh name>" "the name you use with ssh"
die_cmd() {
  printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "$1" >&2
  cmd_err "$2"
  if [[ -n "${3:-}" ]]; then fill_err "$3" "${4:-}"; fi
  exit 1
}
warn_cmd() { warn "$1"; cmd_err "$2"; }

# The command that shows whether kiz server's parts run: on kiz server itself, or from a PC that names it
status_cmd() { if [[ -n "${KIZ_SERVER:-}" || -f .kiz-server ]]; then echo "./kiz server status"; else echo "./kiz status"; fi; }

# shellcheck shell=bash
# What the lines and the setups run as root on a target carry (scripts/scan-host.sh, scripts/scan-install.sh): source it.

code_only() {   # code_only <script>: the script without its comment lines (but #!), to keep the line short to paste
  # Heredocs are kept whole (a file the script writes). A comment line inside a multi-line string would be dropped
  # too, and change the program: the tests compare what bash reads from both (tests/test_kiz_cli.py, bash_program)
  awk '
    NR == 1 && /^#!/ { print; next }
    end != "" { print; line = $0; if (dash) sub(/^\t+/, "", line); if (line == end) end = ""; next }
    /^[[:space:]]*#/ { next }
    { print
      if (match($0, /(^|[^<])<<-?[[:space:]]*(\\|["'"'"'])?[A-Za-z_][A-Za-z0-9_-]*/)) {
        end = substr($0, RSTART, RLENGTH); sub(/^[^<]*<</, "", end)
        dash = (substr(end, 1, 1) == "-"); sub(/^-?[[:space:]]*/, "", end); gsub(/[\\"'"'"']/, "", end)
      } }' "$1"
}
version_of() {   # version_of NAME: the pinned version in versions.env
  local v
  v="$(sed -n "s/^$1=//p" versions.env)"
  [[ -n "$v" ]] || die "$1 is missing from versions.env"
  printf '%q' "$v"
}
gz64() {   # gz64 <file>: the file as base64 of gzip, one line (macOS's base64 has no -w0)
  gzip -9nc "$1" | base64 | tr -d '\n'
}
gz64_code() {   # gz64_code <script>: gz64 of the script's code_only
  code_only "$1" | gzip -9nc | base64 | tr -d '\n'
}

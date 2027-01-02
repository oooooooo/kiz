# shellcheck shell=bash
# Words for a command another machine's login shell reads (over ssh): source it, do not run it.
#   kiz_remote_quote <word>...   the words, each quoted, with a space between

# Not printf %q: for a control character it writes bash's $'...', which /bin/sh (dash, the login shell of an account
# made with useradd on Ubuntu and Debian) does not read: the word would not arrive as it is.
# Single quotes hold every other byte as it is in every shell. A ' and a \ are written outside them ('\'' and '\\'):
# fish, unlike sh, reads a \ inside single quotes too.
kiz_remote_quote() {
  local LC_ALL=C   # bytes: a name need not be UTF-8
  local word before out sep="" special="[\\\\']"
  for word in "$@"; do
    # a plain word stays as it is (but one starting with =, which zsh expands)
    if [[ "$word" =~ ^[A-Za-z0-9_@%+:,./-][A-Za-z0-9_@%+=:,./-]*$ ]]; then
      out="$word"
    else
      out="'"
      # shellcheck disable=SC2053,SC2295  # a pattern, on purpose
      while [[ "$word" == *$special* ]]; do
        before="${word%%$special*}"
        out+="$before'\\${word:${#before}:1}'"
        word="${word:${#before}+1}"
      done
      out+="$word'"
    fi
    printf '%s%s' "$sep" "$out"
    sep=" "
  done
}

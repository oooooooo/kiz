# kiz-core: Python (standard library only) on a distroless base: no shell, no package manager.
# Both images come from versions.env (compose.yaml and the CI pass them; the defaults are the same).
ARG PYTHON_IMAGE=python:3.14.10-slim-trixie@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f
ARG DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13@sha256:d74d144baa124dd9defd01d71872bb56c49d4441dba6153ccf790364f97e64b1

# ---- build: Python and the Debian packages it needs, with Debian's security fixes, gathered in /out ----
FROM ${DISTROLESS_IMAGE} AS base
FROM ${PYTHON_IMAGE} AS build
COPY --from=base /etc/passwd /etc/group /out/etc/
# upgrade: Debian's security fixes reach kiz before either base image is rebuilt with them (each build runs this
# again: compose.yaml's no_cache, --no-cache in ./kiz self-scan). A package list that cannot be fetched stops the
# build (--error-on=any): plain apt-get update goes on with the lists it has, and the fixes would be missed. The packages
# below are copied over the distroless ones, with their records in var/lib/dpkg/status.d, so the
# vulnerability scan still sees which versions are in the image.
RUN bash -euo pipefail <<'SH'
apt-get update --error-on=any
apt-get upgrade -y --no-install-recommends
apt-get install -y --no-install-recommends tzdata ca-certificates
rm -rf /var/lib/apt/lists/*

# libc6 libgcc-s1: Python itself; libssl3t64: https and hashlib; zlib1g libzstd1 libbz2-1.0 liblzma5:
# compression (tarfile reads the scan bundles); tzdata: heartbeat_time's time zone; ca-certificates: https
packages="libc6 libgcc-s1 libssl3t64 zlib1g libzstd1 libbz2-1.0 liblzma5 tzdata ca-certificates"
mkdir -p /out/var/lib/dpkg/status.d
all_files=""
for p in $packages; do
  # each listing on its own: a failure in "dpkg -L | …" would be hidden, and the record written below
  # would name a version whose files were not copied
  files="$(dpkg -L "$p")"
  all_files+="$files"$'\n'
  while IFS= read -r f; do
    case "$f" in /usr/share/doc/*|/usr/share/man/*|/usr/share/lintian/*|/usr/share/info/*) continue ;; esac
    if [[ -d "$f" && ! -L "$f" ]] || [[ ! -e "$f" && ! -L "$f" ]]; then continue; fi
    dir="$(readlink -f "$(dirname "$f")")"        # /lib -> /usr/lib: the base has the same links
    mkdir -p "/out$dir"
    cp -a "$f" "/out$dir/"
  done <<< "$files"
  dpkg-query -s "$p" > "/out/var/lib/dpkg/status.d/$p"
  for m in /var/lib/dpkg/info/"$p".md5sums /var/lib/dpkg/info/"$p":*.md5sums; do
    if [[ -f "$m" ]]; then cp "$m" "/out/var/lib/dpkg/status.d/$p.md5sums"; fi
  done
done
mkdir -p /out/etc/ssl/certs
cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/   # made by update-ca-certificates, not in dpkg -L

# Python: the interpreter and the standard library. Not copied: site-packages (pip, setuptools, wheel and
# what they bundle: kiz-core uses the standard library only), tests, tools to build C extensions, Tk, IDLE.
v="$(python -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
mkdir -p /out/usr/local/bin /out/usr/local/lib
cp -a "/usr/local/bin/python$v" /out/usr/local/bin/
ln -s "python$v" /out/usr/local/bin/python3
ln -s "python$v" /out/usr/local/bin/python
cp -a /usr/local/lib/libpython"$v".so.1.0 /out/usr/local/lib/
cp -a "/usr/local/lib/python$v" /out/usr/local/lib/
cd "/out/usr/local/lib/python$v"
rm -rf site-packages/* test idlelib tkinter turtledemo ensurepip config-"$v"-*
# An extension module whose libraries are not among the packages above would fail on import: drop it
# (sqlite3, readline, curses, dbm, ctypes, uuid's C part). kiz_core.image_check loads every one that stays.
keep_libs="$(sed -n 's#.*/\(lib[^/]*\.so[^/]*\)$#\1#p' <<< "$all_files" | sort -u)"$'\n'"libpython$v.so.1.0"
for so in lib-dynload/*.so; do
  deps="$(ldd "$so")"
  for lib in $(awk '/=>/ {print $1}' <<< "$deps"); do
    if ! grep -qxF "$lib" <<< "$keep_libs"; then
      echo "not in the image: $(basename "$so") (needs $lib)"
      rm "$so"
      break
    fi
  done
done

# the kiz user (uid 10001, as before: kiz-state volumes made by earlier images stay its own)
echo 'kiz:x:10001:10001:kiz:/var/lib/kiz:/sbin/nologin' >> /out/etc/passwd
echo 'kiz:x:10001:' >> /out/etc/group
# kiz-agent-spool, kiz-agent-scan-in, kiz-agent-scan-out, kiz-otlp (the OTLP gateway's): a new volume takes this folder's owner (the scan container's
# image has no such folder: it mounts them after kiz-core)
mkdir -p /out/var/lib/kiz /out/var/lib/kiz-agent-spool /out/var/lib/kiz-agent-scan/in /out/var/lib/kiz-agent-scan/out \
  /out/var/lib/kiz-otlp
chown 10001:10001 /out/var/lib/kiz /out/var/lib/kiz-agent-spool /out/var/lib/kiz-agent-scan/in /out/var/lib/kiz-agent-scan/out \
  /out/var/lib/kiz-otlp
SH

# ---- the image: no RUN with a shell from here on (there is none) ----
FROM ${DISTROLESS_IMAGE}
COPY --from=build /out/ /
WORKDIR /opt/kiz-core
COPY kiz_core ./kiz_core
USER 10001:10001
ENV PYTHONUNBUFFERED=1 KIZ_CONFIG=/etc/kiz/kiz.toml HOME=/var/lib/kiz
# A library, the CA certificates or the time zones left behind would only show at run time: fail the build
RUN ["python", "-m", "kiz_core.image_check"]
# The commit this image was built from (./kiz passes it): the dashboard links to its source (AGPL-3.0 section 13)
ARG KIZ_SOURCE_REV=""
ENV KIZ_SOURCE_REV=${KIZ_SOURCE_REV}
ENTRYPOINT ["python", "-m", "kiz_core"]
CMD ["serve"]

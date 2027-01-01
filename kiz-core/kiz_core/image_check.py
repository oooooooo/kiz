"""Checks, while the kiz-core image is built, that Python has everything kiz uses.

The image is distroless: Python and its libraries are copied onto a base with no shell. A library left
behind would not show until the code that needs it runs (the first https request, the first heartbeat),
so the build runs this and fails instead:
  - every kiz_core module imports
  - every extension module of Python (lib-dynload) loads: its shared libraries are there
  - https can verify certificates (CA certificates are found)
  - time zones are found (heartbeat_time is read in the configured time zone)
Run with: python -m kiz_core.image_check   (exit 1 and the problems on stderr when something is missing)
"""
from __future__ import annotations

import importlib
import importlib.machinery
import importlib.util
import pkgutil
import ssl
import sys
import sysconfig
from pathlib import Path

import kiz_core


def kiz_modules() -> list[str]:
    return sorted(m.name for m in pkgutil.walk_packages(kiz_core.__path__, "kiz_core.")
                  if m.name != "kiz_core.__main__")


def imports() -> list[str]:
    problems = []
    for name in kiz_modules():
        try:
            importlib.import_module(name)
        except Exception as e:   # noqa: BLE001 — any failure to import is the finding
            problems.append(f"kiz module {name} does not import: {e}")
    return problems


def extensions(folder: Path | None = None) -> list[str]:
    """Each extension module in the folder (default: Python's lib-dynload), loaded from its file."""
    folder = folder or Path(sysconfig.get_path("platstdlib")) / "lib-dynload"
    problems = []
    for path in sorted(folder.glob("*.so")):
        name = path.name.split(".", 1)[0]
        if name in sys.modules:
            continue
        try:
            spec = importlib.util.spec_from_file_location(
                name, path, loader=importlib.machinery.ExtensionFileLoader(name, str(path)))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            sys.modules[name] = module   # _curses_panel imports _curses, which loads only once per process
        except Exception as e:   # noqa: BLE001
            problems.append(f"Python extension {name} does not load ({path}): {e}")
    return problems


def certificates() -> list[str]:
    if ssl.create_default_context().cert_store_stats()["x509_ca"] == 0:
        paths = ssl.get_default_verify_paths()
        return [f"no CA certificates found (cafile {paths.cafile}, SSL_CERT_FILE {paths.openssl_cafile_env}): "
                "https requests cannot be verified"]
    return []


def time_zones() -> list[str]:
    # the system's data (tzdata in the image), not the tzdata Python package: the image has no packages
    import zoneinfo
    if not any((Path(p) / "Asia" / "Tokyo").is_file() for p in zoneinfo.TZPATH):
        return [f"time zone data not found in {', '.join(zoneinfo.TZPATH) or 'no folder'}"]
    return []


def main() -> int:
    problems = imports() + extensions() + certificates() + time_zones()
    for p in problems:
        print(f"image check: {p}", file=sys.stderr)
    if not problems:
        print("image check: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

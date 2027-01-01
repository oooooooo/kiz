"""Run one fuzz target under Atheris (./dev fuzz starts it so):

    python -m fuzz.harness <name> <libFuzzer's arguments...>

The target is imported inside Atheris' instrumentation, with what it imports of kiz_core and fuzz, so the fuzzer
follows their branches. (atheris.instrument_all() broke the run on Python 3.14: "fuzz target exited" at the first
exception, 2026-12-18.)"""

import importlib
import logging
import sys


def main(argv: list[str]) -> None:
    import atheris   # only here: the corpus replay in ./dev test runs without Atheris

    name, rest = argv[1], [argv[0], *argv[2:]]
    logging.disable(logging.CRITICAL)   # the targets log each refusal: millions of lines otherwise
    with atheris.instrument_imports(include=["kiz_core", "fuzz"]):
        target = importlib.import_module(f"fuzz.fuzz_{name}")
    atheris.Setup(rest, target.one)
    atheris.Fuzz()


if __name__ == "__main__":
    main(sys.argv)

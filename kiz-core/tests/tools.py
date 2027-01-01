"""A test whose tool is missing fails, saying what to install: a test that skips checked nothing, and a run of the
suite that passes would say the code works where it was never run."""
import functools
import shutil


def missing(test, what: str, how: str):
    """fail the test: <what> is not here; <how> installs it"""
    test.fail(f"{what} is not available on this machine, so this test cannot check anything: {how}")


def needs(program: str, how: str):
    """a test method that runs <program>: it fails when <program> is not on PATH"""
    def wrap(f):
        @functools.wraps(f)
        def run(self, *a, **k):
            if shutil.which(program) is None:
                missing(self, program, how)
            return f(self, *a, **k)
        return run
    return wrap

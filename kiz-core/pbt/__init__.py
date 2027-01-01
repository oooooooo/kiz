"""kiz-core's property tests (Hypothesis): each states what must hold for every input of a kind, and Hypothesis
makes hundreds of them. ./dev test runs them with the pinned Hypothesis (uv); kiz-core itself stays on the standard
library. In ./dev ci the examples are the same on every run (derandomize): a merge never fails by chance."""

import os

from hypothesis import HealthCheck, settings

settings.register_profile("kiz", max_examples=300, deadline=None, database=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("kiz-ci", parent=settings.get_profile("kiz"), derandomize=True)
# ./dev mutate: mutmut runs a test more than once in one process (each time from another TestCase), which Hypothesis
# refuses as differing executors; the same examples every time, so a change is never noticed by chance
settings.register_profile("kiz-mutate", parent=settings.get_profile("kiz-ci"), suppress_health_check=[
    *settings.get_profile("kiz").suppress_health_check, HealthCheck.differing_executors])
settings.load_profile("kiz-mutate" if os.environ.get("KIZ_MUTATE") else
                      "kiz-ci" if os.environ.get("KIZ_DEV_CI") else "kiz")

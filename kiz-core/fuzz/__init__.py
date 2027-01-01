"""kiz-core's fuzz targets (./dev fuzz): each fuzz_<name>.py has one(data), which takes any bytes and must raise
nothing but the refusal its code documents. Atheris (libFuzzer) runs them in ./dev ci; tests/test_fuzz_corpus.py
replays their corpus/ and crashes/ in every ./dev test, without Atheris."""

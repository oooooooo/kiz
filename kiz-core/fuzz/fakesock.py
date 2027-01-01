"""A connection that hands an HTTP handler the fuzzer's bytes as the request and keeps its answer: the handler runs
whole (setup, parse, answer), with no socket, thread or timer of its own."""

import io


class Conn:
    def __init__(self, data: bytes, cert: dict | None = None):
        self.data, self.cert, self.sent = data, cert, bytearray()

    def makefile(self, mode, buffering=-1):
        return io.BytesIO(self.data) if "r" in mode else io.BytesIO()

    def sendall(self, b):
        self.sent += b

    def settimeout(self, t):
        pass

    def getpeercert(self):
        return self.cert

    def shutdown(self, how):
        pass

    def close(self):
        pass

"""Deadline dan batas response bersama untuk request eksternal."""

import time


class DeadlineExceeded(TimeoutError):
    """Deadline total operasi eksternal sudah lewat."""


class Deadline:
    def __init__(self, seconds, *, clock=time.monotonic):
        if seconds <= 0:
            raise ValueError("Deadline harus lebih dari nol detik.")
        self._clock = clock
        self.end = clock() + seconds

    @classmethod
    def at(cls, end, *, clock=time.monotonic):
        deadline = cls.__new__(cls)
        deadline._clock = clock
        deadline.end = end
        return deadline

    def remaining(self):
        return self.end - self._clock()

    def timeout(self, maximum=None):
        remaining = self.remaining()
        if remaining <= 0:
            raise DeadlineExceeded("Batas waktu operasi eksternal habis.")
        if maximum is None:
            return remaining
        return min(maximum, remaining)

    def check(self):
        if self.remaining() <= 0:
            raise DeadlineExceeded("Batas waktu operasi eksternal habis.")


def read_response_limited(response, max_bytes):
    """Baca body httpx streaming dengan cap; response harus context manager."""
    chunks = bytearray()
    for chunk in response.iter_bytes():
        chunks.extend(chunk)
        if len(chunks) > max_bytes:
            raise ValueError("Response layanan eksternal terlalu besar.")
    return bytes(chunks)

"""Large RPC replies must survive short writes from unbuffered Docker stdout."""

from _check import expect, summary  # noqa: E402

import io

from worker.client import write_all


class ShortWriter(io.BytesIO):
    def write(self, data):
        return super().write(data[:137])


payload = bytes(range(256)) * 8192
stream = ShortWriter()
write_all(stream, payload)
expect(stream.getvalue() == payload)

empty = ShortWriter()
write_all(empty, b"")
expect(empty.getvalue() == b"")

for stalled in (None, 0):

    class StalledWriter:
        def __init__(self, result):
            self.result = result

        def write(self, data):
            return self.result

    try:
        write_all(StalledWriter(stalled), payload)
    except OSError:
        pass
    else:
        raise AssertionError("stalled transport must fail, never truncate or spin")

raise SystemExit(summary())

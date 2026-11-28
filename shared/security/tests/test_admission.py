import asyncio
from contextlib import ExitStack
import unittest

from beepboop_security.admission import Admission, Limited
from beepboop_security.body_limit import BodyLimit


class AdmissionTests(unittest.TestCase):
    def test_fairness_release_and_global_capacity(self):
        gate = Admission(total=3, per_user=2, starts=10)
        with ExitStack() as stack:
            stack.enter_context(gate.admit("alice"))
            stack.enter_context(gate.admit("alice"))
            with self.assertRaises(Limited), gate.admit("alice"):
                self.fail("over-limit work ran")
            stack.enter_context(gate.admit("bob"))
            with self.assertRaises(Limited), gate.admit("carol"):
                self.fail("global capacity exceeded")
        with gate.admit("alice"):
            pass
        self.assertEqual(gate._active, 0)

    def test_rolling_rate_and_bounded_identity_table(self):
        now = [0.0]
        gate = Admission(total=2, per_user=1, starts=2, identities=1, clock=lambda: now[0])
        for _ in range(2):
            with gate.admit("alice"):
                pass
        with self.assertRaises(Limited) as caught, gate.admit("alice"):
            self.fail()
        self.assertEqual(caught.exception.retry_after, 60)
        with self.assertRaises(Limited), gate.admit("bob"):
            self.fail()
        now[0] = 60
        with gate.admit("bob"):
            pass
        self.assertEqual(len(gate._users), 1)

    def test_exception_releases_capacity(self):
        gate = Admission(total=1, per_user=1, starts=10)
        with self.assertRaises(RuntimeError), gate.admit("alice"):
            raise RuntimeError("execution failed")
        with gate.admit("bob"):
            pass

    def test_chunked_body_before_downstream(self):
        async def run():
            called, output = [], []

            async def app(scope, receive, send):
                called.append((await receive())["body"])

            async def send(message):
                output.append(message)

            for chunks, accepted in [([b"ab", b"cd"], True), ([b"ab", b"cde"], False)]:
                it = iter(chunks)

                async def receive(it=it, chunks=chunks):
                    value = next(it)
                    return {"type": "http.request", "body": value, "more_body": value != chunks[-1]}

                await BodyLimit(app, {("POST", "/exec"): 4})(
                    {"type": "http", "method": "POST", "path": "/exec"}, receive, send
                )
                if not accepted:
                    self.assertEqual(output[0]["status"], 413)
            self.assertEqual(called, [b"abcd"])

        asyncio.run(run())

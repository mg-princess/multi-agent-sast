import tempfile
import unittest
from pathlib import Path

from token_sast.queueing import SQLiteLeaseQueue


def finding(fingerprint: str, severity: str = "medium"):
    return {
        "fingerprint": fingerprint,
        "severity": severity,
        "uncertainty": 0.2,
        "origins": ["test"],
        "source": None,
        "sink": None,
        "metadata": {},
    }


class LeaseQueueTests(unittest.TestCase):
    def test_seed_is_idempotent_and_priority_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = SQLiteLeaseQueue(Path(directory) / "jobs.sqlite")
            self.assertEqual(queue.seed("repo", [finding("low", "low"), finding("high", "high")]), 2)
            self.assertEqual(queue.seed("repo", [finding("high", "high")]), 0)
            lease = queue.claim("worker")
            self.assertEqual(lease.payload["fingerprint"], "high")

    def test_expired_lease_is_reclaimed_and_stale_completion_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = [100.0]
            queue = SQLiteLeaseQueue(Path(directory) / "jobs.sqlite", now=lambda: clock[0])
            queue.seed("repo", [finding("one")])
            old = queue.claim("old", lease_seconds=10)
            self.assertIsNone(queue.claim("other", lease_seconds=10))
            clock[0] = 111.0
            self.assertFalse(queue.fail(old, "stale failure"))
            new = queue.claim("new", lease_seconds=10)
            self.assertNotEqual(old.lease_token, new.lease_token)
            self.assertFalse(queue.complete(old, {"wrong": True}))
            self.assertTrue(queue.complete(new, {"ok": True}))
            self.assertEqual(queue.completed_result("repo", "one"), {"ok": True})
            self.assertEqual(queue.stats()["completed"], 1)

    def test_release_retries_then_fails_at_attempt_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = SQLiteLeaseQueue(Path(directory) / "jobs.sqlite", max_attempts=2)
            queue.seed("repo", [finding("one")])
            first = queue.claim("worker")
            self.assertTrue(queue.release(first, "retry"))
            second = queue.claim("worker")
            self.assertTrue(queue.release(second, "again"))
            self.assertEqual(queue.stats()["failed"], 1)

    def test_claim_can_be_scoped_to_repository_context(self):
        with tempfile.TemporaryDirectory() as directory:
            queue = SQLiteLeaseQueue(Path(directory) / "jobs.sqlite")
            queue.seed("repo-a", [finding("a", "critical")])
            queue.seed("repo-b", [finding("b", "low")])
            lease = queue.claim("worker", repository_id="repo-b")
            self.assertEqual(lease.payload["fingerprint"], "b")


if __name__ == "__main__":
    unittest.main()

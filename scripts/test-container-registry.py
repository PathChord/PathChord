#!/usr/bin/env python3
"""Release channel policy and interrupted promotion checks."""
import unittest

from container_registry import ARCHES, ROLES, plan, platforms


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.digests = {role: "sha256:" + str(i) * 64 for i, role in enumerate(ROLES)}
        self.tags = {role: {} for role in ROLES}

    def updates(self, channel):
        return plan(channel, self.digests, self.tags)

    def test_exact_tags_before_aliases_and_resume_after_every_interruption(self):
        changes = self.updates("v1.10.3")
        self.assertEqual(changes, [(role, tag) for tag in ("1.10.3", "1.10", "latest") for role in ROLES])
        for i, (role, tag) in enumerate(changes):
            self.tags[role][tag] = self.digests[role]
            self.assertEqual(self.updates("v1.10.3"), changes[i + 1:])

    def test_conflict_in_second_repository_blocks_both(self):
        self.tags["ingress"]["1.2.3"] = "sha256:" + "a" * 64
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.updates("1.2.3")

    def test_maintenance_does_not_regress_aliases(self):
        self.tags["egress"]["1.10.0"] = "newer"
        self.assertEqual([tag for _, tag in self.updates("1.9.10")], ["1.9.10"] * 2 + ["1.9"] * 2)
        self.tags["ingress"]["1.9.11"] = "newer"
        self.assertEqual([tag for _, tag in self.updates("1.9.10")], ["1.9.10"] * 2)

    def test_nightly_precedes_edge_and_cannot_be_replaced(self):
        nightly = "0.4.2-nightly.20260615.123"
        self.assertEqual(plan("edge", self.digests, self.tags, nightly),
                         [(role, tag) for tag in (nightly, "edge") for role in ROLES])
        self.tags["ingress"][nightly] = "different"
        with self.assertRaisesRegex(ValueError, "immutable"):
            plan("edge", self.digests, self.tags, nightly)

    def test_edge_and_non_release_channels(self):
        self.assertEqual(self.updates("edge"), [(role, "edge") for role in ROLES])
        for name in ("candidate", "v1.0.0-rc.1", "latest", "01.0.0", "nightly", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.updates(name)

    def test_missing_role_or_platform(self):
        manifests = [{"platform": {"os": "linux", "architecture": arch}, "digest": digest}
                     for arch, digest in zip(ARCHES, self.digests.values())]
        self.assertEqual(set(platforms({"manifests": manifests})), set(ARCHES))
        for entries in ([], manifests[:1], manifests[1:] * 2, manifests * 2):
            with self.assertRaises(ValueError):
                platforms({"manifests": entries})
        del self.digests["ingress"]
        with self.assertRaises(ValueError):
            self.updates("edge")


if __name__ == "__main__":
    unittest.main()

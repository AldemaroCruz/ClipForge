from unittest import TestCase

from scripts.int_progressive_network import (
    CURRENT_CIDR,
    EXPANDED_CIDR,
    HISTORICAL_FIREWALL,
    NETWORK_PATH,
    NOBLE_FIREWALL,
    PROJECT,
    SUBNET,
    SUBNET_PATH,
    assess,
)


def fixture(cidr, allocated=36, noble_source=None):
    total = 64 if cidr == CURRENT_CIDR else 128
    subnet = {
        "name": SUBNET,
        "network": f"https://www.googleapis.com{NETWORK_PATH}",
        "ipCidrRange": cidr,
        "utilizationDetails": {"ipv4Utilizations": [{"totalAllocatedIp": allocated, "totalFreeIp": total - allocated}]},
    }
    reservations = [
        {
            "subnetwork": f"https://www.googleapis.com{SUBNET_PATH}",
            "address": address,
            "prefixLength": 28,
            "purpose": "SERVERLESS",
            "status": "RESERVED",
        }
        for address in ("10.80.0.16", "10.80.0.32")
    ]

    def firewall(name, source, identity):
        return {
            "name": name,
            "network": subnet["network"],
            "direction": "INGRESS",
            "sourceRanges": [source],
            "targetServiceAccounts": [f"{identity}@{PROJECT}.iam.gserviceaccount.com"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}],
        }

    return (
        subnet,
        reservations,
        firewall(NOBLE_FIREWALL, noble_source or cidr, "clipforge-db01-noble-int"),
        firewall(HISTORICAL_FIREWALL, CURRENT_CIDR, "clipforge-postgres-int"),
    )


class NetworkCapacityTests(TestCase):
    def test_observed_26_cannot_cover_both_additional_blocks(self):
        report = assess(*fixture(CURRENT_CIDR))
        self.assertEqual(report["free_ipv4"], 28)
        self.assertEqual(report["conservative_additional_blocks"], 0)
        self.assertEqual(report["status"], "blocked")

    def test_25_covers_the_same_reservations_and_full_block_margin(self):
        report = assess(*fixture(EXPANDED_CIDR))
        self.assertEqual(report["free_ipv4"], 92)
        self.assertEqual(report["conservative_additional_blocks"], 4)
        self.assertEqual(report["status"], "passed")

    def test_unknown_allocations_cannot_be_assumed_to_share_a_block(self):
        report = assess(*fixture(EXPANDED_CIDR, allocated=39))
        self.assertEqual(report["unattributed_ipv4"], 3)
        self.assertEqual(report["conservative_additional_blocks"], 1)
        self.assertEqual(report["status"], "blocked")

    def test_with_expansion_the_active_rule_must_admit_the_new_range(self):
        report = assess(*fixture(EXPANDED_CIDR, noble_source=CURRENT_CIDR))
        self.assertIn(f"unexpected {NOBLE_FIREWALL} access rule", report["reasons"])
        self.assertEqual(report["status"], "blocked")

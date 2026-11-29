"""Read the INT Direct VPC promotion margin from Compute Engine."""

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import urlencode, urlsplit


PROJECT = "clipforgebeta2"
REGION = "us-central1"
SUBNET = "clipforge-int-base-run"
NETWORK = "clipforge-int-base"
CURRENT_CIDR = "10.80.0.0/26"
EXPANDED_CIDR = "10.80.0.0/25"
NOBLE_FIREWALL = "clipforge-int-db01-noble-postgres-from-run"
HISTORICAL_FIREWALL = "clipforge-int-base-pg-from-run"
COMPUTE_PATH = f"/compute/v1/projects/{PROJECT}"
REGIONAL = f"/regions/{REGION}"
SUBNET_PATH = f"/compute/v1/projects/{PROJECT}{REGIONAL}/subnetworks/{SUBNET}"
NETWORK_PATH = f"/compute/v1/projects/{PROJECT}/global/networks/{NETWORK}"
REQUIRED_ADDITIONAL_BLOCKS = 2
BLOCK_PREFIX = 28


class ComputeResponseError(Exception):
    """An unexpected HTTP status from Compute Engine."""


def compute_get(token, path, query=()):
    """Fetch only Compute metadata from the fixed INT project."""
    connection = HTTPSConnection("compute.googleapis.com", timeout=20)
    try:
        connection.request(
            "GET", f"{COMPUTE_PATH}{path}?{urlencode(query)}", headers={"Authorization": f"Bearer {token}"}
        )
        with connection.getresponse() as response:
            if response.status != 200:
                raise ComputeResponseError(response.status)
            return json.load(response)
    finally:
        connection.close()


def regional_addresses(token):
    """Iterate over the pages of the regional address inventory."""
    query = {"fields": "items(address,prefixLength,purpose,status,subnetwork),nextPageToken"}
    seen = set()
    while True:
        page = compute_get(token, f"{REGIONAL}/addresses", query)
        yield from page.get("items", [])
        token_value = page.get("nextPageToken")
        if not token_value:
            return
        if token_value in seen:
            raise ValueError("repeated Compute address inventory page")
        seen.add(token_value)
        query["pageToken"] = token_value


def assess(subnet, addresses, firewall, historical):
    """Count the blocks that can be guaranteed even with unattributed allocations."""
    cidr = subnet["ipCidrRange"]
    if (
        subnet["name"] != SUBNET
        or urlsplit(subnet["network"]).path != NETWORK_PATH
        or cidr not in (CURRENT_CIDR, EXPANDED_CIDR)
    ):
        raise ValueError("unexpected INT subnetwork")
    network = ipaddress.IPv4Network(cidr)
    primary, = (
        value for value in subnet["utilizationDetails"]["ipv4Utilizations"] if not value.get("rangeName")
    )
    allocated, free = (int(primary[key]) for key in ("totalAllocatedIp", "totalFreeIp"))
    if min(allocated, free) < 0 or allocated + free != network.num_addresses:
        raise ValueError("inconsistent primary IPv4 utilization")

    occupied = {network[0], network[1], network[-2], network[-1]}
    reservations = []
    for address in addresses:
        if urlsplit(address.get("subnetwork", "")).path != SUBNET_PATH:
            continue
        reserved = ipaddress.IPv4Network((address["address"], address.get("prefixLength") or 32))
        if not reserved.subnet_of(network):
            raise ValueError("reservation outside the INT primary range")
        occupied.update(reserved)
        reservations.append({"cidr": str(reserved), "purpose": address.get("purpose"), "status": address["status"]})

    unknown = allocated - len(occupied)
    if unknown < 0:
        raise ValueError("subnet utilization and address inventory disagree")
    eligible = [str(block) for block in network.subnets(new_prefix=BLOCK_PREFIX) if occupied.isdisjoint(block)]
    # Each otherwise unattributed IP can occupy one distinct aligned block.
    margin = max(0, len(eligible) - unknown)

    reasons = []
    firewall_checks = {}
    for observed, name, source, target in (
        (firewall, NOBLE_FIREWALL, cidr, "clipforge-db01-noble-int"),
        (historical, HISTORICAL_FIREWALL, CURRENT_CIDR, "clipforge-postgres-int"),
    ):
        firewall_checks[name] = observed.get("sourceRanges")
        if (
            observed.get("name") != name
            or urlsplit(observed.get("network", "")).path != NETWORK_PATH
            or observed.get("direction") != "INGRESS"
            or observed.get("disabled", False)
            or observed.get("sourceRanges") != [source]
            or observed.get("targetServiceAccounts") != [f"{target}@{PROJECT}.iam.gserviceaccount.com"]
            or observed.get("allowed") != [{"IPProtocol": "tcp", "ports": ["5432"]}]
        ):
            reasons.append(f"unexpected {name} access rule")
    if margin < REQUIRED_ADDITIONAL_BLOCKS:
        reasons.append("insufficient aligned /28 margin for deployment and rollback")
    return {
        "status": "blocked" if reasons else "passed",
        "reasons": reasons,
        "cidr": cidr,
        "allocated_ipv4": allocated,
        "free_ipv4": free,
        "reservations": sorted(reservations, key=lambda value: value["cidr"]),
        "unattributed_ipv4": unknown,
        "aligned_blocks_without_known_allocations": eligible,
        "conservative_additional_blocks": margin,
        "required_additional_blocks": REQUIRED_ADDITIONAL_BLOCKS,
        "firewall_source_ranges": firewall_checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Write the sanitized result to this file.")
    args = parser.parse_args()
    token = sys.stdin.readline().strip()
    try:
        if not token:
            raise ValueError("missing Google Cloud access token on stdin")
        subnet = compute_get(token, f"{REGIONAL}/subnetworks/{SUBNET}", {"views": "WITH_UTILIZATION"})
        firewall = compute_get(token, f"/global/firewalls/{NOBLE_FIREWALL}")
        historical = compute_get(token, f"/global/firewalls/{HISTORICAL_FIREWALL}")
        result = assess(subnet, regional_addresses(token), firewall, historical)
    except ComputeResponseError as error:
        result = {"status": "blocked", "reasons": [f"Compute Engine metadata returned HTTP {error}"]}
    except (AttributeError, HTTPException, KeyError, OSError, TypeError, ValueError) as error:
        result = {"status": "blocked", "reasons": [f"missing or invalid Compute metadata ({type(error).__name__})"]}
    report = {
        "schema": "clipforge-int-progressive-network-1",
        "observed_utc": datetime.now(timezone.utc).isoformat(),
        "project": PROJECT,
        "region": REGION,
        "subnet": SUBNET,
        **result,
    }
    content = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.write_text(content, encoding="utf-8")
    else:
        print(content, end="")
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

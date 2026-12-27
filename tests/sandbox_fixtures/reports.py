"""Tool output built to meet the parser sandbox's limits, for tests/test_sandbox.py and tests/test_run.py."""

# Ports enough, with the host fields below, for the answer to pass the 64 MiB cap while the report stays under 1 MB.
OVER_CAP_PORTS = 12_000


def nmap_over_cap(ports: int = OVER_CAP_PORTS) -> bytes:
    """An nmap report whose parse answers past sandbox.MAX_WIRE: the residual docs/engineering/known-gaps.md names.

    nmap_xml_v1 copies the host's address and state, each up to 256 characters, into every port's record. Here both
    are 256 astral characters, 4 bytes each in the report and 12 in the answer, which writes every character past
    ASCII as an escape, so each port's few dozen bytes of report answer about 6 KB. Real nmap writes a short address
    and a fixed state word.
    """
    long = "\U0001F600" * 256
    rows = "".join(f'<port protocol="tcp" portid="{n % 65535 + 1}"><state state="open" reason="syn-ack"/></port>'
                   for n in range(ports))
    return (f'<?xml version="1.0"?><nmaprun><host><status state="{long}"/><address addr="{long}" addrtype="ipv4"/>'
            f"<ports>{rows}</ports></host></nmaprun>").encode("utf-8")

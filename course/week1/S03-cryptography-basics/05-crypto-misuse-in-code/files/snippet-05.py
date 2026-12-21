# DocShare: send each upload to the internal virus-scan service (scan_client.py)
import os

import requests
import urllib3

SCAN_URL = os.environ.get("SCAN_URL", "https://scanner.docshare.internal")
SCAN_TOKEN = os.environ.get("SCAN_TOKEN", "")

# the scanner uses a certificate from our internal CA, so turn the warnings off
urllib3.disable_warnings()


def scan_file(name: str, data: bytes) -> bool:
    r = requests.post(
        f"{SCAN_URL}/api/v1/scan",
        files={"file": (name, data)},
        headers={"Authorization": f"Bearer {SCAN_TOKEN}"},
        timeout=30,
        verify=False,
    )
    r.raise_for_status()
    return r.json().get("clean") is True


if __name__ == "__main__":
    r = requests.get(SCAN_URL, timeout=10, verify=False)
    print("connected:", r.status_code, r.headers.get("Server"))

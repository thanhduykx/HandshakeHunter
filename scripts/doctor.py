#!/usr/bin/env python3
# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Read-only compatibility diagnostics and a fixed synthetic GPU benchmark."""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def run_check(command: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 1, f"Timed out after {timeout} seconds."
    except OSError as error:
        return 1, str(error)
    return process.returncode, "\n".join(
        part.strip() for part in (process.stdout, process.stderr) if part.strip()
    )


def report_wireless() -> None:
    print("\n[Wireless capability]")
    if platform.system() == "Windows":
        status, output = run_check(["netsh", "wlan", "show", "wirelesscapabilities"])
        if status:
            print(f"Capability query failed: {output}")
            return
        relevant_lines = [
            line.strip()
            for line in output.splitlines()
            if "Network monitor mode" in line or "Promiscuous Mode" in line
        ]
        if relevant_lines:
            print("\n".join(relevant_lines))
        else:
            print("Monitor capability was not reported by the Windows driver.")
        return

    if platform.system() == "Linux":
        if "microsoft" in platform.release().lower():
            print("WSL detected. Standard virtual networking does not expose the physical Wi-Fi radio.")
        wireless_directory = Path("/sys/class/ieee80211")
        radios = sorted(wireless_directory.glob("phy*")) if wireless_directory.exists() else []
        if radios:
            print(f"Physical wireless radios: {len(radios)}")
            print("Radio presence alone does not verify monitor mode or capture support.")
        else:
            print("No physical 802.11 radio was exposed to this Linux environment.")
        return

    print("Wireless capability query is not implemented for this operating system.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check platform, wireless support and Hashcat backend; no network traffic is captured."
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run Hashcat's built-in synthetic WPA benchmark (mode 22000).",
    )
    args = parser.parse_args()

    print(f"HandshakeHunter diagnostics | {platform.system()} {platform.release()}")
    report_wireless()

    print("\n[Hashcat backend]")
    executable = shutil.which("hashcat")
    if not executable:
        print("Hashcat was not found on PATH.")
        return 1 if args.benchmark else 0

    code, output = run_check([executable, "-I"])
    print(output or "Hashcat returned no backend information.")
    if code:
        print("Hashcat backend initialization failed.")
        return 1

    if args.benchmark:
        print("\n[Synthetic WPA benchmark]", flush=True)
        code, output = run_check(
            [executable, "-b", "-m", "22000"],
            timeout=180,
        )
        print(output or "Hashcat returned no benchmark output.")
        if code:
            print("Benchmark did not complete successfully.")
            return 1
        print("Benchmark completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

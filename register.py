"""Trade a reMarkable one-time code for the long-lived token the gateway needs.

Run this on your own computer, never on the server: the token can read every note in
your reMarkable cloud, and anything a server prints ends up in its logs.
"""
import getpass
import json
import sys

from remarkable_mcp.sync import register_device

CODE_URL = "https://my.remarkable.com/device/desktop/connect"


def main() -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Run this in a terminal on your own computer, so the token is not saved to a log.", file=sys.stderr)
        return 2
    code = getpass.getpass(f"One-time code from {CODE_URL} (hidden): ").strip()
    try:
        token = json.dumps(register_device(code))
    except RuntimeError as exc:
        print(f"Registration failed: {exc}", file=sys.stderr)
        return 1
    print("\nSet this whole line as REMARKABLE_TOKEN on your host, then clear this terminal:\n")
    print(token)
    return 0


if __name__ == "__main__":
    sys.exit(main())

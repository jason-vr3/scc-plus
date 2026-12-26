"""Check the configured local SCC endpoint without inheriting an HTTP proxy."""
import argparse
import json
import os
import sys
import time
from urllib.request import build_opener, ProxyHandler

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import VERSION


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("--wait", type=int, default=0)
    args = parser.parse_args()
    with open(args.config, encoding="utf-8") as stream:
        web = (yaml.safe_load(stream) or {}).get("web") or {}
    host = web.get("host") or "127.0.0.1"
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    if ":" in host:
        host = f"[{host}]"
    url = f"http://{host}:{int(web.get('port', 7578))}/healthz"
    opener = build_opener(ProxyHandler({}))
    end = time.monotonic() + args.wait
    while True:
        try:
            with opener.open(url, timeout=3) as response:
                data = json.load(response)
            if data.get("ok") and data.get("version") == VERSION:
                print(f"SCC-plus v{VERSION} ready")
                return
        except (OSError, ValueError):
            pass
        if time.monotonic() >= end:
            raise SystemExit("SCC-plus health check failed")
        time.sleep(1)


if __name__ == "__main__":
    main()

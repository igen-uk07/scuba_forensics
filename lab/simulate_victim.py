#!/usr/bin/env python3
"""
lab/simulate_victim.py — Local victim click -> submit -> redirect simulator.
"""

from __future__ import annotations

import time
import urllib.parse
import urllib.request
import webbrowser


def simulate(base_url: str = "http://127.0.0.1:5055", open_browser: bool = False) -> None:
    if not base_url.startswith("http://127.0.0.1"):
        raise ValueError("Lab simulator may only target 127.0.0.1")

    if open_browser:
        webbrowser.open(base_url)
        time.sleep(1.0)

    # 1. Visit landing page
    with urllib.request.urlopen(f"{base_url}/", timeout=5) as resp:
        print("GET / ->", resp.status)
    time.sleep(0.5)

    # 2. Load login page
    with urllib.request.urlopen(f"{base_url}/login", timeout=5) as resp:
        print("GET /login ->", resp.status)
    time.sleep(0.5)

    # 3. Submit dummy lab token
    data = urllib.parse.urlencode({"user": "demo_victim", "token": "lab_dummy_token"}).encode("utf-8")
    req = urllib.request.Request(f"{base_url}/login", data=data, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        print("POST /login ->", resp.status, resp.geturl())


if __name__ == "__main__":
    simulate()

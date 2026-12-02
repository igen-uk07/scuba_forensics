#!/usr/bin/env python3
"""
SCUBA FORENSICS — Web Dashboard Launcher
Thin launcher around `scuba.web.create_app()`.
"""

from __future__ import annotations

import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(BASE_DIR, ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from scuba.config import load_config  # noqa: E402
from scuba.web import create_app  # noqa: E402

_CFG = load_config()
app = create_app(_CFG)


if __name__ == "__main__":
    print("Starting SCUBA Forensics Web Dashboard...")
    print(f"Open http://{_CFG.host}:{_CFG.port} in your browser")
    try:
        from waitress import serve  # type: ignore

        serve(app, host=_CFG.host, port=_CFG.port, threads=8)
    except ImportError:
        app.run(debug=False, host=_CFG.host, port=_CFG.port, threaded=True)

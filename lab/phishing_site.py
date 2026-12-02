#!/usr/bin/env python3
"""
lab/phishing_site.py — Localhost-only training/lab phishing simulation page.
Bound strictly to 127.0.0.1 for safe forensic artifact generation.
"""

from __future__ import annotations

from flask import Flask, redirect, request

app = Flask(__name__)

_BANNER = (
    "<div style='background:#7f1d1d;color:#fecaca;padding:8px 14px;font-family:sans-serif;"
    "font-size:12px;text-align:center;font-weight:bold;'>"
    "TRAINING / LAB SIMULATION ONLY — DO NOT ENTER REAL CREDENTIALS</div>"
)


@app.route("/")
def index():
    return f"""<!DOCTYPE html><html><body style="font-family:sans-serif;margin:0;background:#f8fafc;">
    {_BANNER}
    <div style="max-width:420px;margin:60px auto;padding:24px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;">
      <h2>Example Bank — Account Verification (Lab)</h2>
      <p>Your account requires verification.</p>
      <a href="/login">Proceed to Verification</a>
    </div></body></html>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Never store or log real passwords; simulate redirect after submit
        return redirect("/complete")
    return f"""<!DOCTYPE html><html><body style="font-family:sans-serif;margin:0;background:#f8fafc;">
    {_BANNER}
    <div style="max-width:420px;margin:60px auto;padding:24px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;">
      <h2>Sign In (Lab Simulation)</h2>
      <form method="POST">
        <label>Demo User<br><input name="user" value="demo_victim" style="width:100%;padding:8px;margin:6px 0;"></label><br>
        <label>Demo Token<br><input name="token" type="password" value="lab_dummy_token" style="width:100%;padding:8px;margin:6px 0;"></label><br>
        <button type="submit" style="padding:10px 16px;background:#2563eb;color:#fff;border:none;border-radius:4px;">Verify</button>
      </form>
    </div></body></html>"""


@app.route("/complete")
def complete():
    return f"""<!DOCTYPE html><html><body style="font-family:sans-serif;margin:0;background:#f8fafc;">
    {_BANNER}
    <div style="max-width:420px;margin:60px auto;padding:24px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;">
      <h3>Verification Complete (Lab)</h3>
      <p>Simulated redirect completed.</p>
    </div></body></html>"""


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False)

"""Unit tests for scuba.utils."""

from datetime import datetime, timezone

from scuba.utils import (
    compute_sha256,
    extract_domain,
    fmt_ts,
    is_suspicious_domain,
    levenshtein,
    parse_utc,
    short_ts,
    url_base,
)


def test_parse_utc_iso_and_z():
    dt = parse_utc("2024-03-15T09:15:08Z")
    assert dt == datetime(2024, 3, 15, 9, 15, 8, tzinfo=timezone.utc)


def test_parse_utc_unix_epoch():
    dt = parse_utc(1710494108)
    assert dt == datetime(2024, 3, 15, 9, 15, 8, tzinfo=timezone.utc)


def test_parse_utc_chrome_microseconds():
    # 2024-03-15T09:15:08Z in Chrome epoch (microseconds since 1601-01-01)
    chrome_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    target = datetime(2024, 3, 15, 9, 15, 8, tzinfo=timezone.utc)
    chrome_us = int((target - chrome_epoch).total_seconds() * 1_000_000)
    assert parse_utc(chrome_us) == target


def test_parse_utc_empty():
    assert parse_utc(None) is None
    assert parse_utc("") is None


def test_extract_domain_and_url_base():
    assert extract_domain("https://Sub.Example.com:8443/login?a=1") == "sub.example.com"
    assert extract_domain("example.com/path") == "example.com"
    assert url_base("https://example.com/login?next=/home#top") == "https://example.com/login"


def test_formatting_helpers():
    dt = datetime(2024, 3, 15, 9, 15, 8, tzinfo=timezone.utc)
    assert fmt_ts(dt) == "2024-03-15 09:15:08 UTC"
    assert short_ts(dt) == "09:15:08"
    assert fmt_ts(None) == "N/A"
    assert short_ts(None) == "N/A"


def test_levenshtein_and_suspicious_domain():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("paypal.com", "paypa1.com") == 1
    assert is_suspicious_domain("payload.xyz") is True
    assert is_suspicious_domain("secure-bankofamerica-verify.com") is True
    assert is_suspicious_domain("paypa1.com") is True
    assert is_suspicious_domain("google.com") is False


def test_compute_sha256(tmp_path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"scuba-forensics")
    digest = compute_sha256(str(f))
    assert len(digest) == 64
    assert digest == compute_sha256(str(f))

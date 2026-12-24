"""Privacy classification rules - the gate in front of the word Elite."""
from __future__ import annotations

from testing.privacy_tests import classify


def test_elite_when_exit_ip_differs_and_nothing_leaks():
    outcome = classify("203.0.113.9", "198.51.100.20", {"host": "echo", "accept": "*/*"})
    assert outcome.verdict == "verified_elite"


def test_transparent_when_exit_ip_equals_client_ip():
    outcome = classify("203.0.113.9", "203.0.113.9", {})
    assert outcome.verdict == "transparent"


def test_transparent_when_client_ip_appears_in_forwarded_headers():
    outcome = classify("203.0.113.9", "198.51.100.20",
                       {"x-forwarded-for": "203.0.113.9, 10.0.0.1"})
    assert outcome.verdict == "transparent"
    assert "x-forwarded-for" in outcome.leaked_headers


def test_anonymous_when_anonymising_header_present_without_a_leak():
    outcome = classify("203.0.113.9", "198.51.100.20", {"via": "1.1 squid"})
    assert outcome.verdict == "verified_anonymous"


def test_unknown_when_endpoint_reports_nothing():
    outcome = classify("203.0.113.9", None, {})
    assert outcome.verdict == "privacy_unknown"

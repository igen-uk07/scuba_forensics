"""
scuba.parsers — exports all parsers
"""

from scuba.parsers.browser import ChromeParser
from scuba.parsers.dns import DnsParser
from scuba.parsers.network import NetworkParser
from scuba.parsers.system import SystemParser

__all__ = ["ChromeParser", "DnsParser", "NetworkParser", "SystemParser"]

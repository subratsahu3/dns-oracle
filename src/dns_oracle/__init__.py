"""DNS Oracle: explainable DNS threat, DGA entropy, homograph, and local sinkhole."""

from .analyzer import DomainVerdict, analyze_batch, analyze_domain, shannon_entropy
from .proxy import build_nxdomain_reply, parse_dns_qname

__all__ = [
    "DomainVerdict",
    "analyze_batch",
    "analyze_domain",
    "build_nxdomain_reply",
    "parse_dns_qname",
    "shannon_entropy",
]
__version__ = "0.1.0"

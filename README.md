# DNS Oracle

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/dns-oracle/](https://subratsahu3.github.io/dns-oracle/)

Explainable DNS threat, DGA entropy, punycode homograph, CNAME-cloaking, and DNS tunneling forensics engine + local UDP sinkhole proxy.

## Features
- **Explainable Scoring (0–100):** Replaces opaque blocklists with clear diagnostics for DGA Shannon entropy, digit density, brand typosquatting (Levenshtein), IDN/Punycode homographs, CNAME cloaking, and exfiltration subdomains.
- **Local UDP DNS Firewall:** Built-in RFC 1035 wire-format parser & UDP sinkhole returning `NXDOMAIN` for blocked queries.
- **Interactive Web Forensics Console:** Score batches of domains live in your browser and export `/etc/hosts` or AdGuard/Pi-hole block rules.

## Quick Start

```bash
pip install -e .
dns-oracle check github.com paypa1.com x9k4m2p8q7z1w3v5.tk
dns-oracle serve --port 5354 --block-above 60
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`

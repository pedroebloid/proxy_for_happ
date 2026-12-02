#!/usr/bin/env python3
"""Aggregate public proxy URI subscriptions and rank TCP-reachable nodes."""
import base64, concurrent.futures, json, re, socket, time
from pathlib import Path
from urllib.parse import urlsplit
import requests

ROOT = Path(__file__).parent
OUT = ROOT / "public"
SCHEMES = ("vmess://", "vless://", "trojan://", "ss://", "socks://",
           "socks5://", "http://", "https://", "hysteria2://", "hy2://", "tuic://")
TIMEOUT = 4
MAX_WORKERS = 80

def decode_payload(raw):
    candidates = [raw]
    compact = re.sub(r"\s+", "", raw)
    try:
        candidates.append(base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore"))
    except Exception:
        pass
    return max(candidates, key=lambda s: sum(s.count(x) for x in SCHEMES))

def load_sources():
    urls = [x.strip() for x in (ROOT / "sources.txt").read_text().splitlines()
            if x.strip() and not x.lstrip().startswith("#")]
    lines, errors = [], []
    for url in urls:
        try:
            r = requests.get(url, timeout=15, headers={"User-Agent": "Happ-Auto-Proxy/1.0"})
            r.raise_for_status()
            payload = decode_payload(r.text)
            lines.extend(line.strip() for line in payload.splitlines() if line.strip())
        except Exception as exc:
            errors.append({"source": url, "error": str(exc)[:240]})
    return lines, errors

def endpoint(uri):
    try:
        if uri.startswith("vmess://"):
            raw = uri[8:].split("#", 1)[0]
            obj = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
            return obj.get("add"), int(obj.get("port", 0))
        if uri.startswith("ss://"):
            # SIP002: method:password@host:port, optionally base64-wrapped
            body = uri[5:].split("#", 1)[0].split("?", 1)[0]
            if "@" not in body:
                body = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode()
            hostport = body.rsplit("@", 1)[1]
            p = urlsplit("//" + hostport)
            return p.hostname, p.port
        p = urlsplit(uri)
        return p.hostname, p.port
    except Exception:
        return None, None

def probe(uri):
    host, port = endpoint(uri)
    if not host or not port:
        return None
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return round((time.perf_counter() - start) * 1000, 1)
    except Exception:
        return None

def main():
    raw, errors = load_sources()
    unique = list(dict.fromkeys(x for x in raw if x.startswith(SCHEMES)))
    # Preserve a URI as one line; drop control characters and whitespace.
    unique = [re.sub(r"[\r\n\t ]+", "", x) for x in unique]
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        timings = list(pool.map(probe, unique))
    ranked = sorted(((ms, uri) for ms, uri in zip(timings, unique) if ms is not None),
                    key=lambda item: item[0])
    OUT.mkdir(exist_ok=True)
    (OUT / "all.txt").write_text("\n".join(unique) + ("\n" if unique else ""), encoding="utf-8")
    (OUT / "fastest.txt").write_text("\n".join(uri for _, uri in ranked) +
                                     ("\n" if ranked else ""), encoding="utf-8")
    status = {
        "sources_configured": len([x for x in (ROOT / "sources.txt").read_text().splitlines()
                                   if x.strip() and not x.lstrip().startswith("#")]),
        "unique_nodes": len(unique), "tcp_reachable": len(ranked),
        "fastest_tcp_ms": ranked[0][0] if ranked else None,
        "probe_note": "TCP connect latency from GitHub Actions runner; not end-to-end VPN throughput.",
        "source_errors": errors
    }
    (OUT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(status, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()

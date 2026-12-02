#!/usr/bin/env python3
"""Aggregate public proxy URI subscriptions and rank TCP-reachable nodes."""

import base64
import concurrent.futures
import html
import json
import re
import socket
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests

ROOT = Path(__file__).parent
OUT = ROOT / "public"

SCHEMES = (
    "vmess://", "vless://", "trojan://", "ss://",
    "socks://", "socks5://", "http://", "https://",
    "hysteria2://", "hy2://", "tuic://"
)

TIMEOUT = 4
MAX_WORKERS = 80


def decode_payload(raw):
    candidates = [raw]
    compact = re.sub(r"\s+", "", raw)

    try:
        decoded = base64.b64decode(
            compact + "=" * (-len(compact) % 4)
        ).decode("utf-8", "ignore")
        candidates.append(decoded)
    except Exception:
        pass

    return max(
        candidates,
        key=lambda s: sum(s.count(x) for x in SCHEMES)
    )


def load_sources():
    source_file = ROOT / "sources.txt"
    urls = [
        x.strip()
        for x in source_file.read_text().splitlines()
        if x.strip() and not x.lstrip().startswith("#")
    ]

    lines, errors = [], []

    for url in urls:
        try:
            response = requests.get(
                url,
                timeout=15,
                headers={"User-Agent": "Happ-Auto-Proxy/1.0"}
            )
            response.raise_for_status()
            payload = decode_payload(response.text)

            lines.extend(
                line.strip()
                for line in payload.splitlines()
                if line.strip()
            )
        except Exception as exc:
            errors.append({
                "source": url,
                "error": str(exc)[:240]
            })

    return lines, errors, len(urls)


def endpoint(uri):
    try:
        if uri.startswith("vmess://"):
            raw = uri[8:].split("#", 1)[0]
            obj = json.loads(
                base64.b64decode(raw + "=" * (-len(raw) % 4))
            )
            return obj.get("add"), int(obj.get("port", 0))

        if uri.startswith("ss://"):
            body = uri[5:].split("#", 1)[0].split("?", 1)[0]

            if "@" not in body:
                body = base64.urlsafe_b64decode(
                    body + "=" * (-len(body) % 4)
                ).decode()

            hostport = body.rsplit("@", 1)[1]
            parsed = urlsplit("//" + hostport)
            return parsed.hostname, parsed.port

        parsed = urlsplit(uri)
        return parsed.hostname, parsed.port

    except Exception:
        return None, None


def probe(uri):
    host, port = endpoint(uri)

    if not host or not port:
        return None

    start = time.perf_counter()

    try:
        with socket.create_connection(
            (host, port),
            timeout=TIMEOUT
        ):
            return round(
                (time.perf_counter() - start) * 1000,
                1
            )
    except Exception:
        return None


def create_index(status):
    data = json.dumps(status, ensure_ascii=False, indent=2)
    safe_data = html.escape(data)

    page = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Happ Auto Proxy</title>
<style>
body {{
    font-family: Arial, sans-serif;
    max-width: 700px;
    margin: 40px auto;
    padding: 0 18px;
    background: #10141c;
    color: #f1f5f9;
}}
h1 {{ color: #60a5fa; }}
.card {{
    background: #1e293b;
    padding: 18px;
    border-radius: 12px;
    margin: 16px 0;
}}
a {{
    display: block;
    color: #7dd3fc;
    margin: 14px 0;
    overflow-wrap: anywhere;
}}
small {{ color: #94a3b8; }}
pre {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 12px;
}}
</style>
</head>
<body>
<h1>Happ Auto Proxy</h1>
<p>Автоматически собранные прокси-подписки.</p>

<div class="card">
<h2>Статистика</h2>
<p>Источников: <b>{status["sources_configured"]}</b></p>
<p>Уникальных прокси: <b>{status["unique_nodes"]}</b></p>
<p>TCP-доступных: <b>{status["tcp_reachable"]}</b></p>
<p>Минимальная TCP-задержка: <b>{status["fastest_tcp_ms"] if status["fastest_tcp_ms"] is not None else "нет данных"}</b> мс</p>
</div>

<div class="card">
<h2>Подписки</h2>
<a href="all.txt">Все прокси — all.txt</a>
<a href="fastest.txt">Доступные по TCP — fastest.txt</a>
<a href="status.json">Статус сборки — status.json</a>
</div>

<div class="card">
<h2>Информация</h2>
<small>TCP-задержка измеряется с сервера GitHub Actions.
Она не является показателем реальной скорости VPN на телефоне.</small>
</div>

<div class="card">
<h2>Технический статус</h2>
<pre>{safe_data}</pre>
</div>
</body>
</html>
"""

    (OUT / "index.html").write_text(page, encoding="utf-8")


def main():
    raw, errors, source_count = load_sources()

    unique = list(dict.fromkeys(
        x for x in raw if x.startswith(SCHEMES)
    ))

    unique = [
        re.sub(r"[\r\n\t ]+", "", x)
        for x in unique
    ]

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as pool:
        timings = list(pool.map(probe, unique))

    ranked = sorted(
        (
            (ms, uri)
            for ms, uri in zip(timings, unique)
            if ms is not None
        ),
        key=lambda item: item[0]
    )

    OUT.mkdir(exist_ok=True)

    (OUT / "all.txt").write_text(
        "\n".join(unique) + ("\n" if unique else ""),
        encoding="utf-8"
    )

    (OUT / "fastest.txt").write_text(
        "\n".join(uri for _, uri in ranked)
        + ("\n" if ranked else ""),
        encoding="utf-8"
    )

    status = {
        "sources_configured": source_count,
        "unique_nodes": len(unique),
        "tcp_reachable": len(ranked),
        "fastest_tcp_ms": ranked[0][0] if ranked else None,
        "probe_note": (
            "TCP connect latency from GitHub Actions runner; "
            "not end-to-end VPN throughput."
        ),
        "source_errors": errors
    }

    (OUT / "status.json").write_text(
        json.dumps(status, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    create_index(status)

    print(json.dumps(status, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

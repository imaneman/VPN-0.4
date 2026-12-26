#!/usr/bin/env python3
"""VPN-0.4 Server Factory: Collects, probes (TCP + TLS), and publishes 20 balanced shards."""
import base64
import concurrent.futures
import datetime
import json
import random
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from pathlib import Path

GITHUB_USER = "imaneman"
GITHUB_REPO = "VPN-0.4"
GITHUB_BRANCH = "main"
SHARD_COUNT = 20
NODES_PER_SHARD = 15  # 20 shards x 15 verified fast nodes = 300 live high-speed configs

UPSTREAM_FEEDS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/reality",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/DE",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/NL",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/US",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/GB",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/FR",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/FI",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
]

BLOCKED_TAGS = ("RU", "RUSSIA", "MOSCOW", "IR", "IRAN", "CN", "CHINA", "HK", "HONG", "BY", "BELARUS", "KP", "SY")
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s\"'<>]+", re.I)


def safe_b64(data: str) -> str:
    s = re.sub(r"\s+", "", (data or "").strip()).replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def extract_uris(text: str) -> list[str]:
    if not text:
        return []
    out = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip().lower().startswith(("vless://", "vmess://", "trojan://", "ss://"))
    ]
    if out:
        return list(dict.fromkeys(out))
    try:
        dec = safe_b64(text)
        out = [
            ln.strip()
            for ln in dec.splitlines()
            if ln.strip().lower().startswith(("vless://", "vmess://", "trojan://", "ss://"))
        ]
    except Exception:
        pass
    if not out:
        out = URI_RE.findall(text)
    return list(dict.fromkeys(out))


def parse_basic(uri: str) -> dict | None:
    low = uri.lower()
    try:
        if low.startswith(("vless://", "trojan://")):
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username:
                return None
            q = urllib.parse.parse_qs(u.query)
            qv = lambda k, d="": (q.get(k, [d])[0] or d)
            sec = qv("security", "tls" if low.startswith("trojan://") else "none").lower()
            if sec not in ("tls", "reality"):
                return None
            if sec == "reality" and not qv("pbk"):
                return None
            remark = urllib.parse.unquote(u.fragment or "").upper()
            if any(bad in remark for bad in BLOCKED_TAGS):
                return None
            return {
                "uri": uri,
                "protocol": "VLESS" if low.startswith("vless://") else "TROJAN",
                "security": sec.upper(),
                "host": u.hostname,
                "port": int(u.port),
                "sni": qv("sni", qv("host", u.hostname)),
                "prio": 0 if sec == "reality" else 1,
            }
        if low.startswith("vmess://"):
            obj = json.loads(safe_b64(uri[8:]))
            host = str(obj.get("add", "")).strip()
            port = int(obj.get("port", 0))
            uid = str(obj.get("id", "")).strip()
            if not host or port <= 0 or not uid:
                return None
            tls = str(obj.get("tls", "")).lower()
            if tls not in ("tls", "1", "true"):
                return None
            remark = str(obj.get("ps", "")).upper()
            if any(bad in remark for bad in BLOCKED_TAGS):
                return None
            return {
                "uri": uri,
                "protocol": "VMESS",
                "security": "TLS",
                "host": host,
                "port": port,
                "sni": str(obj.get("sni") or obj.get("host") or host),
                "prio": 2,
            }
    except Exception:
        return None
    return None


def fetch_feed(url: str) -> list[str]:
    try:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={"User-Agent": "VPN-0.4-Factory/1.0"})
        with urllib.request.urlopen(req, timeout=12, context=ctx) as resp:
            if resp.status == 200:
                return extract_uris(resp.read(650000).decode("utf-8", errors="ignore"))
    except Exception:
        pass
    return []


def tcp_and_tls_probe(node: dict) -> tuple[int, dict] | None:
    """Fast TCP + TLS handshake verification to eliminate dead or firewalled endpoints."""
    t0 = time.perf_counter()
    try:
        with socket.create_connection((node["host"], node["port"]), timeout=2.0) as sock:
            tcp_ms = int((time.perf_counter() - t0) * 1000)
            if node["security"] == "TLS":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock.settimeout(2.2)
                with ctx.wrap_socket(sock, server_hostname=node["sni"]):
                    total_ms = int((time.perf_counter() - t0) * 1000)
                    return total_ms, node
            return tcp_ms, node
    except Exception:
        return None


def main() -> None:
    print("[1/4] Fetching upstream feeds...")
    raw_uris: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for part in ex.map(fetch_feed, UPSTREAM_FEEDS):
            if part:
                random.shuffle(part)
                raw_uris.extend(part[:160])

    print(f"      Collected {len(raw_uris)} raw URIs.")

    parsed: list[dict] = []
    seen_ep: set[str] = set()
    for u in raw_uris:
        nd = parse_basic(u)
        if nd:
            ep = f"{nd['host'].lower()}:{nd['port']}"
            if ep not in seen_ep:
                seen_ep.add(ep)
                parsed.append(nd)

    random.shuffle(parsed)
    parsed.sort(key=lambda x: x["prio"])
    candidates = parsed[:900]
    print(f"[2/4] Probing {len(candidates)} unique encrypted candidates (TCP + TLS)...")

    verified: list[tuple[int, dict]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
        for res in ex.map(tcp_and_tls_probe, candidates):
            if res is not None:
                verified.append(res)

    verified.sort(key=lambda x: (x[1]["prio"] * 90 + x[0]))
    target_total = SHARD_COUNT * NODES_PER_SHARD
    best_uris = [item[1]["uri"] for item in verified[:target_total]]
    print(f"[3/4] Verified {len(verified)} alive servers; selecting top {len(best_uris)} for {SHARD_COUNT} shards.")

    if len(best_uris) < 20:
        print("[WARN] Too few servers verified in this run; keeping previous configs.")
        return

    out_dir = Path("configs")
    out_dir.mkdir(parents=True, exist_ok=True)

    # Round-robin balance top servers across all 20 shards so every shard gets fast low-latency nodes
    buckets: list[list[str]] = [[] for _ in range(SHARD_COUNT)]
    for idx, uri in enumerate(best_uris):
        buckets[idx % SHARD_COUNT].append(uri)

    shard_urls: list[str] = []
    for i in range(SHARD_COUNT):
        (out_dir / f"shard_{i}.txt").write_text("\n".join(buckets[i]) + "\n", encoding="utf-8")
        cdn = "gcore.jsdelivr.net" if i % 2 == 0 else "fastly.jsdelivr.net"
        shard_urls.append(f"https://{cdn}/gh/{GITHUB_USER}/{GITHUB_REPO}@{GITHUB_BRANCH}/configs/shard_{i}.txt")

    (out_dir / "sub.txt").write_text("\n".join(best_uris) + "\n", encoding="utf-8")
    manifest = {
        "version": 41,
        "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_verified": len(best_uris),
        "shard_count": SHARD_COUNT,
        "shards": shard_urls,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[4/4] Published {SHARD_COUNT} balanced shards + manifest.json successfully!")


if __name__ == "__main__":
    main()

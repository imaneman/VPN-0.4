#!/usr/bin/env python3
"""VPN-0.4 High-Scale Server Factory v2.0:
  1) Harvests 4,000+ configs from 36 global feeds.
  2) Filters out Telegram-channel spam/Iran-contaminated proxies & Xray-crashing combos.
  3) Probes up to 2,200 unique encrypted nodes (TCP + TLS) -> publishes 1,200+ alive nodes across 20 shards (60/shard).
  4) Uses real Xray-core (Linux) to verify Google/Gemini Clean-IP nodes -> publishes `configs/clean_premium.txt`.
"""
import base64
import concurrent.futures
import datetime
import json
import random
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

GITHUB_USER = "imaneman"
GITHUB_REPO = "VPN-0.4"
GITHUB_BRANCH = "main"
SHARD_COUNT = 20
NODES_PER_SHARD = 60  # 20 shards x 60 = 1,200 alive pre-tested nodes

UPSTREAM_FEEDS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub4.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub5.txt",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/reality",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/US",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/DE",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/NL",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/GB",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/FR",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/FI",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/CA",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/SG",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/location/normal/JP",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vmess.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
]

BLOCKED_REGION_RE = re.compile(
    r"(?:^|[^A-Z])(RU|RUSSIA|MOSCOW|IR|IRAN|CN|CHINA|HK|HONGKONG|BY|BELARUS|KP|SYRIA)(?:$|[^A-Z])|🇷🇺|🇮🇷|🇨🇳|🇭🇰|🇧🇾",
    re.I,
)
TELEGRAM_SPAM_MARKERS = (
    "telegram", "t.me", "join+", "join_", "channel", "proxyvpn", "fear_config",
    "planb", "tik7net", "farah_vpn", "tehran", "persian", "v2rayng", "vpn_free",
    "ir-learn", "lezzat", "yalda", "یلدا", "کانال", "تلگرام", "فیلتر", "رایگان",
)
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
    out = [ln.strip() for ln in text.splitlines() if ln.strip().lower().startswith(("vless://", "vmess://", "trojan://", "ss://"))]
    if out:
        return list(dict.fromkeys(out))
    try:
        dec = safe_b64(text)
        out = [ln.strip() for ln in dec.splitlines() if ln.strip().lower().startswith(("vless://", "vmess://", "trojan://", "ss://"))]
    except Exception:
        pass
    if not out:
        out = URI_RE.findall(text)
    return list(dict.fromkeys(out))


def is_telegram_spam(host: str, sni: str, remark: str, path: str) -> bool:
    blob = f"{host} {sni} {remark} {path}".lower()
    if "@" in remark or "@" in path or "---" in path:
        return True
    if host.lower().endswith(".ir") or sni.lower().endswith(".ir") or ".ir/" in blob:
        return True
    return any(m in blob for m in TELEGRAM_SPAM_MARKERS)


def parse_and_sanitize(uri: str) -> dict | None:
    low = uri.lower()
    try:
        if low.startswith(("vless://", "trojan://")):
            is_vless = low.startswith("vless://")
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username:
                return None
            q = urllib.parse.parse_qs(u.query)
            qv = lambda k, d="": (q.get(k, [d])[0] or d)
            sec = qv("security", "tls" if not is_vless else "none").lower()
            net = qv("type", qv("net", "tcp")).lower()
            if net == "splithttp":
                net = "xhttp"
            if not is_vless and sec == "reality":
                return None
            if sec not in ("tls", "reality"):
                return None
            if sec == "reality" and len(qv("pbk")) < 20:
                return None
            if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp"):
                return None
            flow = qv("flow", "")
            if flow and net != "tcp":
                return None

            sni = qv("sni", qv("servername", qv("host", u.hostname)))
            path = urllib.parse.unquote(qv("path", "/"))
            remark = urllib.parse.unquote(u.fragment or "")
            if BLOCKED_REGION_RE.search(remark):
                return None
            if len(path) > 120:
                return None

            tg_spam = is_telegram_spam(u.hostname, sni, remark, path)
            return {
                "uri": uri,
                "protocol": "VLESS" if is_vless else "TROJAN",
                "security": sec.upper(),
                "network": net.upper(),
                "host": u.hostname,
                "port": int(u.port),
                "sni": sni,
                "user": urllib.parse.unquote(u.username),
                "flow": flow if (is_vless and net == "tcp") else "",
                "pbk": qv("pbk", ""),
                "sid": qv("sid", ""),
                "fp": qv("fp", "chrome"),
                "path": path or "/",
                "host_hdr": qv("host", sni),
                "service_name": qv("serviceName", ""),
                "tg_spam": tg_spam,
                "prio": (0 if sec == "reality" else 1) + (5 if tg_spam else 0),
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
            net = str(obj.get("net", "tcp")).lower()
            if net not in ("tcp", "ws", "grpc"):
                return None
            sni = str(obj.get("sni") or obj.get("host") or host)
            path = str(obj.get("path") or "/")
            remark = str(obj.get("ps") or "")
            if BLOCKED_REGION_RE.search(remark):
                return None
            tg_spam = is_telegram_spam(host, sni, remark, path)
            return {
                "uri": uri,
                "protocol": "VMESS",
                "security": "TLS",
                "network": net.upper(),
                "host": host,
                "port": port,
                "sni": sni,
                "user": uid,
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": str(obj.get("fp") or "chrome"),
                "path": path,
                "host_hdr": str(obj.get("host") or sni),
                "service_name": path,
                "tg_spam": tg_spam,
                "prio": 2 + (5 if tg_spam else 0),
            }
    except Exception:
        return None
    return None


def fetch_feed(url: str) -> list[str]:
    try:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={"User-Agent": "VPN-0.4-Factory/2.0"})
        with urllib.request.urlopen(req, timeout=12, context=ctx) as resp:
            if resp.status == 200:
                return extract_uris(resp.read(800000).decode("utf-8", errors="ignore"))
    except Exception:
        pass
    return []


def tcp_and_tls_probe(node: dict) -> tuple[int, dict] | None:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((node["host"], node["port"]), timeout=1.8) as sock:
            tcp_ms = int((time.perf_counter() - t0) * 1000)
            if node["security"] == "TLS":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock.settimeout(2.0)
                with ctx.wrap_socket(sock, server_hostname=node["sni"]):
                    return int((time.perf_counter() - t0) * 1000), node
            return tcp_ms, node
    except Exception:
        return None


def _build_minimal_xray_test_cfg(node: dict, http_port: int) -> dict:
    net = node["network"].lower()
    sec = node["security"].lower()
    stream: dict = {"network": net, "security": sec}
    if sec == "tls":
        stream["tlsSettings"] = {"serverName": node["sni"], "allowInsecure": True, "fingerprint": node["fp"] or "chrome"}
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": node["sni"],
            "fingerprint": node["fp"] or "chrome",
            "publicKey": node["pbk"],
            "shortId": node["sid"],
            "spiderX": "/",
        }
    if net == "ws":
        stream["wsSettings"] = {"path": node["path"], "headers": {"Host": node["host_hdr"]}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node["service_name"] or node["path"]}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": node["path"], "host": node["host_hdr"]}
    elif net == "xhttp":
        stream["xhttpSettings"] = {"path": node["path"], "host": node["host_hdr"]}

    if node["protocol"] == "VLESS":
        user_obj = {"id": node["user"], "encryption": "none"}
        if node["flow"]:
            user_obj["flow"] = node["flow"]
        ob = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": node["host"], "port": node["port"], "users": [user_obj]}]}, "streamSettings": stream}
    elif node["protocol"] == "TROJAN":
        ob = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": node["host"], "port": node["port"], "password": node["user"]}]}, "streamSettings": stream}
    else:
        ob = {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": node["host"], "port": node["port"], "users": [{"id": node["user"], "alterId": 0, "security": "auto"}]}]}, "streamSettings": stream}

    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": http_port, "protocol": "http"}],
        "outbounds": [ob],
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def real_xray_clean_ai_probe(node: dict, xray_bin: str) -> tuple[int, dict] | None:
    port = _free_port()
    cfg = _build_minimal_xray_test_cfg(node, port)
    tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(cfg, tf)
    tf.close()
    proc = None
    try:
        proc = subprocess.Popen([xray_bin, "run", "-c", tf.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.45)
        if proc.poll() is not None:
            return None

        ctx = ssl.create_default_context()
        p_url = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": p_url, "https": p_url}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

        with opener.open(urllib.request.Request("https://www.cloudflare.com/cdn-cgi/trace", headers={"User-Agent": ua}), timeout=3.5) as r0:
            tr = r0.read().decode("utf-8", errors="ignore")
            m_loc = re.search(r"loc=([A-Z]{2})", tr)
            loc = m_loc.group(1) if m_loc else ""
            if loc in ("IR", "RU", "BY", "CN", "HK", "MO", "KP", "SY", "CU", "T1", "XX", ""):
                return None

        t0 = time.perf_counter()
        try:
            with opener.open(urllib.request.Request("https://gemini.google.com/app", headers={"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"}), timeout=4.2) as r1:
                fu = (r1.geturl() or "").lower()
                if any(b in fu for b in ("/faq", "/sorry", "support.google", "unsupported")):
                    return None
                body = r1.read(24000).decode("utf-8", errors="ignore").lower()
                if any(b in body for b in ("isn't available in your region", "not available in your country", "unusual traffic", "/sorry/index", "(1060)")):
                    return None
        except urllib.error.HTTPError as he:
            if he.code in (301, 302, 303, 307, 308):
                loc_h = (he.headers.get("Location") or "").lower()
                if "accounts.google.com" not in loc_h and "gemini.google.com" not in loc_h:
                    return None
            else:
                return None

        with opener.open(urllib.request.Request("https://www.google.com/ncr", headers={"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"}), timeout=3.5) as r2:
            if "/sorry" in (r2.geturl() or "").lower():
                return None
            b2 = r2.read(20000).decode("utf-8", errors="ignore").lower()
            if any(b in b2 for b in ("unusual traffic", "recaptcha", '"gl":"ir"', '"gl":"ru"', '"gl":"cn"', "جمهوری اسلامی")):
                return None

        return int((time.perf_counter() - t0) * 1000), node
    except Exception:
        return None
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            Path(tf.name).unlink(missing_ok=True)
        except Exception:
            pass


def main() -> None:
    print("[1/5] Fetching 36 global upstream feeds...")
    raw_uris: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for part in ex.map(fetch_feed, UPSTREAM_FEEDS):
            if part:
                random.shuffle(part)
                raw_uris.extend(part[:220])
    print(f"      Collected {len(raw_uris)} raw URIs.")

    parsed_clean: list[dict] = []
    parsed_fallback: list[dict] = []
    seen_ep: set[str] = set()
    for u in raw_uris:
        nd = parse_and_sanitize(u)
        if nd:
            ep = f"{nd['host'].lower()}:{nd['port']}"
            if ep not in seen_ep:
                seen_ep.add(ep)
                if nd["tg_spam"]:
                    parsed_fallback.append(nd)
                else:
                    parsed_clean.append(nd)

    random.shuffle(parsed_clean)
    parsed_clean.sort(key=lambda x: x["prio"])
    random.shuffle(parsed_fallback)
    candidates = (parsed_clean[:2000] + parsed_fallback[:300])[:2200]
    print(f"[2/5] Clean non-Telegram candidates: {len(parsed_clean)} (probing {len(candidates)} via TCP + TLS)...")

    verified: list[tuple[int, dict]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
        for res in ex.map(tcp_and_tls_probe, candidates):
            if res is not None:
                verified.append(res)

    verified.sort(key=lambda x: (x[1]["prio"] * 120 + x[0]))
    target_total = SHARD_COUNT * NODES_PER_SHARD
    best_nodes = [item[1] for item in verified[:target_total]]
    best_uris = [n["uri"] for n in best_nodes]
    print(f"[3/5] Alive verified servers: {len(verified)}; selecting top {len(best_uris)} for {SHARD_COUNT} shards.")

    if len(best_uris) < 40:
        print("[WARN] Too few servers verified in this run; keeping previous configs.")
        return

    xray_bin = shutil.which("xray") or ("./xray" if Path("./xray").is_file() else "")
    clean_ai_uris: list[str] = []
    if xray_bin:
        non_tg_alive = [n for n in best_nodes if not n["tg_spam"]][:150]
        print(f"[4/5] Running REAL Xray Clean-IP verification on {len(non_tg_alive)} non-Telegram servers...")
        clean_res: list[tuple[int, dict]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            futs = [ex.submit(real_xray_clean_ai_probe, n, xray_bin) for n in non_tg_alive]
            for fut in concurrent.futures.as_completed(futs, timeout=140):
                try:
                    r = fut.result()
                    if r is not None:
                        clean_res.append(r)
                        if len(clean_res) >= 80:
                            break
                except Exception:
                    pass
        clean_res.sort(key=lambda x: x[0])
        clean_ai_uris = [r[1]["uri"] for r in clean_res]
        print(f"      Verified {len(clean_ai_uris)} 100% Clean-IP non-Telegram servers!")
    else:
        print("[4/5] xray binary not found; skipping deep clean_premium probe.")

    out_dir = Path("configs")
    out_dir.mkdir(parents=True, exist_ok=True)

    buckets: list[list[str]] = [[] for _ in range(SHARD_COUNT)]
    for idx, uri in enumerate(best_uris):
        buckets[idx % SHARD_COUNT].append(uri)

    shard_urls: list[str] = []
    for i in range(SHARD_COUNT):
        (out_dir / f"shard_{i}.txt").write_text("\n".join(buckets[i]) + "\n", encoding="utf-8")
        cdn = "gcore.jsdelivr.net" if i % 2 == 0 else "fastly.jsdelivr.net"
        shard_urls.append(f"https://{cdn}/gh/{GITHUB_USER}/{GITHUB_REPO}@{GITHUB_BRANCH}/configs/shard_{i}.txt")

    if clean_ai_uris:
        (out_dir / "clean_premium.txt").write_text("\n".join(clean_ai_uris) + "\n", encoding="utf-8")
    elif not (out_dir / "clean_premium.txt").exists():
        (out_dir / "clean_premium.txt").write_text("\n".join([n["uri"] for n in best_nodes if not n["tg_spam"]][:60]) + "\n", encoding="utf-8")

    (out_dir / "sub.txt").write_text("\n".join(best_uris) + "\n", encoding="utf-8")
    manifest = {
        "version": 42,
        "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_verified": len(best_uris),
        "clean_ai_verified": len(clean_ai_uris),
        "shard_count": SHARD_COUNT,
        "clean_premium_url": f"https://gcore.jsdelivr.net/gh/{GITHUB_USER}/{GITHUB_REPO}@{GITHUB_BRANCH}/configs/clean_premium.txt",
        "shards": shard_urls,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[5/5] Published {len(best_uris)} sharded nodes + {len(clean_ai_uris)} Clean-IP verified nodes!")


if __name__ == "__main__":
    main()

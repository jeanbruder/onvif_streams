from __future__ import annotations

import argparse
import errno
import ipaddress
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from itertools import islice

from .common import (
    Client,
    DEFAULT_SCAN_PORTS,
    MAX_AUTH_FAILURES,
    OUI_FILES,
    OnvifError,
    RTSP_PORTS,
    TLS_PORTS,
    WEB_PORTS,
    WSD_ADDR,
    _OUI,
    _OUI_LOADED,
    _SKIP_IFACE,
    _url_port,
    fmt_host,
    make_insecure_ctx,
    rehost,
    strip,
    to_py,
    txt,
)
from .inventory import collect

# --------------------------------------------------------------------------
# Réseau local : interfaces, ARP, fabricants (OUI)
# --------------------------------------------------------------------------


def in_container():
    try:
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
            return True
        with open("/proc/1/cgroup", encoding="utf-8", errors="replace") as f:
            txt_ = f.read()
        return any(k in txt_ for k in ("docker", "kubepods", "containerd", "lxc"))
    except OSError:
        return False


def local_interfaces():
    """Interfaces IPv4 globales : [{'iface', 'ip', 'network'}]. Repli : route par défaut en /24."""
    res = []
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                             capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
            if not m or _SKIP_IFACE.match(m.group(1).split("@")[0]):
                continue
            ifc = ipaddress.ip_interface(m.group(2))
            res.append({"iface": m.group(1), "ip": str(ifc.ip), "network": ifc.network})
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    if not res:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))  # UDP : aucun paquet émis, donne l'IP source de la route par défaut
            ip = s.getsockname()[0]
            s.close()
            res.append({"iface": "?", "ip": ip, "network": ipaddress.ip_network(ip + "/24", strict=False)})
        except OSError:
            pass
    return res


def read_arp():
    """Table ARP du noyau : {ip: mac}. Ne contient que les voisins du même segment L2."""
    arp = {}
    try:
        with open("/proc/net/arp", encoding="utf-8", errors="replace") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                    arp[p[0]] = p[3].lower()
    except OSError:
        pass
    return arp




def _load_oui():
    if _OUI_LOADED[0]:
        return
    _OUI_LOADED[0] = True
    for path in OUI_FILES:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = re.match(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$", line)
                    if m:  # IEEE oui.txt
                        _OUI.setdefault("".join(m.group(1, 2, 3)).upper(), m.group(4))
                        continue
                    m = re.match(r"^([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})\s+(\S+)(?:\s+(.*?))?\s*$", line)
                    if m:  # Wireshark manuf (préfixes /24 uniquement)
                        _OUI.setdefault("".join(m.group(1, 2, 3)).upper(), m.group(5) or m.group(4))
                        continue
                    m = re.match(r"^([0-9A-Fa-f]{6})\s+(.+?)\s*$", line)
                    if m:  # nmap-mac-prefixes
                        _OUI.setdefault(m.group(1).upper(), m.group(2))
        except OSError:
            continue


def vendor_of(mac):
    """Fabricant d'après le préfixe MAC (base locale uniquement : ieee-data, nmap ou wireshark)."""
    if not mac:
        return None
    try:
        first = int(mac[:2], 16)
    except ValueError:
        return None
    if first & 0x02:
        return "adresse administrée localement"
    _load_oui()
    return _OUI.get(re.sub(r"[^0-9a-fA-F]", "", mac)[:6].upper())


# --------------------------------------------------------------------------
# WS-Discovery (multicast sur chaque interface + sondes unicast optionnelles)
# --------------------------------------------------------------------------


def wsd_probes():
    """Deux sondes : NetworkVideoTransmitter (caméras/encodeurs) et tds:Device (tout appareil ONVIF)."""
    out = []
    for types in ("dn:NetworkVideoTransmitter", "tds:Device"):
        out.append((
            '<?xml version="1.0" encoding="utf-8"?>'
            '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
            'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
            f"<e:Header><w:MessageID>uuid:{uuid.uuid4()}</w:MessageID>"
            "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
            "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>"
            f"<e:Body><d:Probe><d:Types>{types}</d:Types></d:Probe></e:Body></e:Envelope>"
        ).encode())
    return out


def parse_probe_matches(raw, src_ip):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    out = []
    for m in root.iter():
        if strip(m.tag) != "ProbeMatch":
            continue
        d = to_py(m)
        if not isinstance(d, dict):
            continue
        scopes = (txt(d.get("Scopes")) or "").split()

        def scope(name, scopes=scopes):
            for s in scopes:
                if f"/{name}/" in s:
                    return urllib.parse.unquote(s.split(f"/{name}/", 1)[1])
            return None

        mac = None
        for s in scopes:
            mm = re.search(r"(?i)\bmac/((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})\b", s)
            if mm:
                mac = mm.group(1).lower().replace("-", ":")
                break
        out.append({
            "ip": src_ip,
            "xaddrs": (txt(d.get("XAddrs")) or "").split(),
            "types": (txt(d.get("Types")) or "").split(),
            "name": scope("name"), "hardware": scope("hardware"),
            "profiles": [s.rsplit("/", 1)[-1] for s in scopes if "/Profile/" in s],
            "scopes": scopes, "mac": mac, "via": [],
        })
    return out


def discover(timeout=3.0, iface=None, unicast_targets=None, ifaces=None):
    """WS-Discovery. Multicast sur chaque interface locale (ou seulement `iface`), plus sondes unicast
    vers `unicast_targets` : utile quand le multicast est filtré ou ne traverse pas un VLAN."""
    probes = wsd_probes()
    srcs = [iface] if iface else [i["ip"] for i in (ifaces if ifaces is not None else local_interfaces())]
    socks = {}
    for src in srcs or [None]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            if src:
                s.bind((src, 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
            for p in probes:
                s.sendto(p, WSD_ADDR)
            socks[s] = "multicast"
        except OSError:
            continue
    if unicast_targets:
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            if iface:
                u.bind((iface, 0))
            for n, ip in enumerate(unicast_targets):
                for p in probes:
                    try:
                        u.sendto(p, (ip, 3702))
                    except OSError:
                        pass
                if n % 32 == 31:
                    time.sleep(0.005)  # évite de saturer le tampon d'envoi
            socks[u] = "unicast"
        except OSError:
            pass
    found = {}
    end = time.monotonic() + timeout
    while socks and time.monotonic() < end:
        try:
            ready, _, _ = select.select(list(socks), [], [], 0.25)
        except (OSError, ValueError):
            break
        for s in ready:
            try:
                raw, addr = s.recvfrom(65535)
            except OSError:
                continue
            for rec in parse_probe_matches(raw, addr[0]):
                cur = found.setdefault(rec["ip"], rec)
                if socks[s] not in cur["via"]:
                    cur["via"].append(socks[s])
    for s in socks:
        s.close()
    return list(found.values())


# --------------------------------------------------------------------------
# Scan du réseau local : balayage TCP, sondage ONVIF / RTSP / HTTP
# --------------------------------------------------------------------------


def parse_ports(spec):
    """Parse une liste/range de ports, sans accepter de plage inversée ou démesurée."""
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                if part.count("-") != 1:
                    raise ValueError
                a, b = (int(x.strip()) for x in part.split("-", 1))
                if not (1 <= a <= 65535 and 1 <= b <= 65535):
                    raise ValueError(f"port invalide : {part}")
                if b < a:
                    raise ValueError(f"plage de ports inversée : {part}")
                if b - a + 1 > 200:
                    raise ValueError("liste de ports vide ou trop longue (max 200)")
                rng = range(a, b + 1)
            else:
                p = int(part)
                if not 1 <= p <= 65535:
                    raise ValueError(f"port invalide : {p}")
                rng = (p,)
        except ValueError as exc:
            if str(exc).startswith(("port invalide", "plage de ports", "liste de ports")):
                raise
            raise ValueError(f"port invalide : {part}") from exc
        for port in rng:
            if port not in ports:
                ports.append(port)
            if len(ports) > 200:
                raise ValueError("liste de ports vide ou trop longue (max 200)")
    if not ports:
        raise ValueError("liste de ports vide ou trop longue (max 200)")
    return ports


def resolve_targets(spec, max_hosts, notes):
    """spec : None/'auto' (sous-réseaux locaux) ou 'CIDR[,CIDR...]'. Retourne (hôtes, réseaux, interfaces)."""
    ifaces = local_interfaces()
    own = {i["ip"] for i in ifaces}
    nets = []
    if spec in (None, "", "auto"):
        if not ifaces:
            raise ValueError("aucune interface IPv4 détectée : préciser un réseau, ex. --scan 192.168.0.0/24")
        for i in ifaces:
            net = i["network"]
            if net.num_addresses - 2 > max_hosts:
                alt = ipaddress.ip_network(f"{i['ip']}/24", strict=False)
                notes.append(f"{i['iface']} : réseau {net} trop grand (> {max_hosts} hôtes), "
                             f"balayage limité à {alt}")
                net = alt
            if net not in nets:
                nets.append(net)
    else:
        for part in spec.split(","):
            if part.strip():
                net = ipaddress.ip_network(part.strip(), strict=False)
                if not isinstance(net, ipaddress.IPv4Network):
                    raise ValueError("seul IPv4 est pris en charge")
                nets.append(net)
    hosts = []
    for net in nets:
        if net.is_global:
            raise ValueError(f"{net} est une plage publique : le scan est limité aux réseaux privés/locaux")
        # ip_network() accepte une IP seule en /32 : dans ce cas, hosts() est vide.
        # Pour /31 et /32, ipaddress considère toutes les adresses comme utilisables.
        usable_count = net.num_addresses if net.prefixlen >= 31 else net.num_addresses - 2
        if usable_count > max_hosts:
            raise ValueError(f"{net} contient trop d'hôtes (max {max_hosts}) : préciser un réseau plus petit "
                             "ou relever --max-hosts")
        candidates = [net.network_address] if net.prefixlen == 32 else net.hosts()
        hosts += [str(h) for h in candidates if str(h) not in own]
    hosts = list(dict.fromkeys(hosts))
    if len(hosts) > max_hosts:
        raise ValueError(f"{len(hosts)} hôtes ciblés > --max-hosts {max_hosts}")
    return hosts, nets, ifaces


def tcp_state(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((ip, port))
    except OSError:
        return "none"
    finally:
        s.close()
    if rc == 0:
        return "open"
    if rc == errno.ECONNREFUSED:
        return "closed"  # l'hôte répond (RST) : il est présent
    return "none"


def tcp_scan(hosts, ports, timeout, workers):
    """Balayage TCP à concurrence bornée, sans matérialiser toutes les tâches en mémoire."""
    open_ports, alive = {}, set()
    worker_limit = min(512, max(1, workers))
    tasks = ((host, port) for host in hosts for port in ports)
    # Executor.map planifie avidement les éléments reçus : on lui fournit des lots
    # courts pour garder une empreinte mémoire stable sur les grands sous-réseaux.
    with ThreadPoolExecutor(max_workers=worker_limit) as ex:
        while True:
            batch = list(islice(tasks, worker_limit * 4))
            if not batch:
                break
            states = ex.map(lambda item: tcp_state(item[0], item[1], timeout), batch)
            for (host, port), state in zip(batch, states):
                if state == "open":
                    open_ports.setdefault(host, []).append(port)
                    alive.add(host)
                elif state == "closed":
                    alive.add(host)
    for values in open_ports.values():
        values.sort()
    return open_ports, alive


def rtsp_probe(ip, port, timeout):
    """OPTIONS RTSP sans authentification (RFC 2326 §10.1 / RFC 7826 §13.1) : révèle la bannière du serveur."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall((f"OPTIONS rtsp://{fmt_host(ip)}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n"
                       "User-Agent: onvif_streams\r\n\r\n").encode())
            data = s.recv(2048)
    except OSError:
        return None
    text = data.decode("latin-1", "replace")
    if not text.startswith("RTSP/"):
        return None
    first, *rest = text.split("\r\n")
    hdr = {}
    for line in rest:
        k, sep, v = line.partition(":")
        if sep:
            hdr[k.strip().lower()] = v.strip()
    return {"port": port, "status": first.strip(), "server": hdr.get("server"), "public": hdr.get("public")}


_BANNER_CTX = []


def http_banner(ip, port, timeout):
    if not _BANNER_CTX:  # contexte TLS créé une fois, pas à chaque port sondé
        _BANNER_CTX.append(make_insecure_ctx())
    ctx = _BANNER_CTX[0]
    for scheme in (("https", "http") if port in TLS_PORTS else ("http", "https")):
        req = urllib.request.Request(f"{scheme}://{fmt_host(ip)}:{port}/", headers={"User-Agent": "onvif_streams"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                body, hdr = r.read(4096), r.headers
        except urllib.error.HTTPError as e:
            try:
                body = e.read(4096)
            except OSError:
                body = b""
            hdr = e.headers
        except (urllib.error.URLError, OSError, ValueError, ssl.SSLError):
            continue
        m = re.search(r"<title[^>]*>(.*?)</title>", body.decode("latin-1", "replace"), re.I | re.S)
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else None
        realm = re.search(r'realm="([^"]*)"', hdr.get("WWW-Authenticate", "") or "", re.I)
        return {"port": port, "scheme": scheme, "server": hdr.get("Server"), "title": title or None,
                "realm": realm.group(1) if realm else None}
    return None


def probe_url(cl, url):
    """GetSystemDateAndTime anonyme (appel autorisé sans authentification par la spécification Device).
    None : pas de réponse HTTP ; sinon dict {kind: confirmed|probable|http, status}."""
    try:
        status, data, fault = cl._exchange(url, "tds", "GetSystemDateAndTime", "", "none")
    except OnvifError:
        return None
    if isinstance(data, dict) and "SystemDateAndTime" in data:
        return {"kind": "confirmed", "status": status}
    if fault and re.search(r"notauthorized|not authorized|ter:|onvif", fault, re.I):
        return {"kind": "probable", "status": status}
    return {"kind": "http", "status": status}


def analyze_host(ip, open_ports, wsd, timeout):
    dev = {"ip": ip, "open_ports": sorted(open_ports), "sources": [], "wsd": wsd, "onvif": None,
           "rtsp": None, "http": None, "http401": False}
    if open_ports:
        dev["sources"].append("tcp")
    if wsd:
        dev["sources"] += [f"ws-discovery ({v})" for v in wsd.get("via", [])]
    cl = Client(None, None, timeout=timeout, insecure=True)
    rtsp_ports = set()
    for port in open_ports:  # RTSP d'abord : un port RTSP ne doit pas recevoir de requête HTTP/SOAP
        if port in RTSP_PORTS or port not in WEB_PORTS:
            r = rtsp_probe(ip, port, timeout)
            if r:
                rtsp_ports.add(port)
                dev["rtsp"] = dev["rtsp"] or r
    urls, seen = [], set()
    if wsd:
        for xa in wsd["xaddrs"]:
            u = rehost(xa, ip)
            if u not in seen:
                urls.append(u)
                seen.add(u)
    for port in open_ports:
        if port in RTSP_PORTS or port in rtsp_ports:
            continue
        for sc in (("https", "http") if port in TLS_PORTS else ("http", "https")):
            u = f"{sc}://{fmt_host(ip)}:{port}/onvif/device_service"
            if u not in seen:
                urls.append(u)
                seen.add(u)
    answered = set()  # ports ayant répondu en HTTP : inutile d'essayer l'autre schéma
    best = None
    for u in urls:
        try:
            p = urllib.parse.urlsplit(u)
            port = _url_port(p) or (443 if p.scheme == "https" else 80)
        except (ValueError, OnvifError):
            continue
        if port in answered:
            continue
        r = probe_url(cl, u)
        if r is None:
            continue
        answered.add(port)
        if r["status"] == 401:
            dev["http401"] = True
        if r["kind"] in ("confirmed", "probable") and (best is None or r["kind"] == "confirmed"):
            best = {"kind": r["kind"], "url": u, "port": port, "scheme": p.scheme}
            if r["kind"] == "confirmed":
                break
    dev["onvif"] = best
    if dev["onvif"] or dev["rtsp"] or wsd:
        web = [dev["onvif"]["port"]] if dev["onvif"] else []
        web += [p for p in open_ports if p in WEB_PORTS and p not in web]
        for port in web[:1]:
            dev["http"] = http_banner(ip, port, timeout)
    return dev


def classify(dev):
    o = dev["onvif"]
    if o and o["kind"] == "confirmed":
        return "ONVIF"
    if dev["wsd"]:
        return "ONVIF"  # a répondu à une sonde WS-Discovery ONVIF
    if (o and o["kind"] == "probable") or (dev["http401"] and dev["rtsp"]):
        return "ONVIF (probable)"
    if dev["rtsp"]:
        return "RTSP seul"
    return None


def check_access(cl, url):
    """Un seul appel pour valider l'accès avant la collecte complète : ('ok'|'auth'|'erreur', message)."""
    try:
        cl.call(url, "tds", "GetServices", "<tds:IncludeCapability>false</tds:IncludeCapability>")
        return "ok", ""
    except OnvifError as e:
        m = str(e)
        return ("auth" if "authentification" in m else "erreur"), m




def device_details(d, args, user, password):
    o = d.get("onvif")
    if not o:
        d["detail_status"] = "no_onvif_url"
        return
    url = o["url"]
    cl = Client(user, password, timeout=args.timeout, insecure=url.startswith("https"), debug=args.debug)
    cl.max_auth_failures = MAX_AUTH_FAILURES
    status, msg = check_access(cl, url)
    if status == "auth":
        d["detail_status"] = "auth_refused" if user else "auth_required"
        d["detail_message"] = msg
        return
    ns = argparse.Namespace(force_host=args.force_host, options=args.options)
    try:
        rep = collect(ns, cl, d["ip"], url)
    except OnvifError as exc:
        # Une caméra en erreur (ex. HTTP 404 sur un service) ne doit pas faire perdre tout le scan.
        d["detail_status"] = "collect_error"
        d["detail_message"] = str(exc)
        return
    for stream in rep.get("streams", []):
        stream.pop("rtsp_uri_raw", None)  # secret en mémoire uniquement ; inutile hors campagne de tests
    if cl.max_auth_failures is not None and cl.auth_failures >= cl.max_auth_failures:
        rep["errors"] = [e for e in rep["errors"] if "abandon" not in e]
        rep["errors"].append(f"{cl.auth_failures} refus d'authentification : collecte interrompue pour éviter "
                             "le verrouillage du compte (vérifier identifiants et droits du compte)")
        d["detail_status"] = "partial_auth"
    else:
        d["detail_status"] = "ok"
    if url.startswith("https"):
        rep["notes"].append("TLS non vérifié (certificat auto-signé probable).")
    d["details"] = rep


def scan_lan(args, user, password):
    t0 = time.monotonic()
    notes = []

    def log(m):
        print(f"[scan] {m}", file=sys.stderr)

    ports = parse_ports(args.scan_ports) if args.scan_ports else list(DEFAULT_SCAN_PORTS)
    hosts, nets, ifaces = resolve_targets(args.scan, args.max_hosts, notes)
    if in_container():
        notes.append("exécution dans un conteneur : le multicast WS-Discovery ne sort en général pas d'un réseau "
                     "Docker bridge (lancer avec --network host) ; balayage TCP et sondes unicast restent possibles")
    log(f"{len(hosts)} hôte(s) ciblé(s) ({', '.join(str(n) for n in nets)}), ports TCP : "
        f"{','.join(str(p) for p in ports)}")

    wsd_res = {}

    def run_wsd():
        wsd_res["items"] = discover(args.wsd_timeout, iface=args.iface,
                                    unicast_targets=None if args.no_unicast_wsd else hosts, ifaces=ifaces)

    th = threading.Thread(target=run_wsd, daemon=True)
    th.start()
    open_ports, alive = tcp_scan(hosts, ports, args.connect_timeout, args.workers)
    th.join()
    hostset = set(hosts)
    wsd_all = wsd_res.get("items", [])
    wsd = {r["ip"]: r for r in wsd_all if r["ip"] in hostset}
    if len(wsd) != len(wsd_all):
        notes.append(f"{len(wsd_all) - len(wsd)} réponse(s) WS-Discovery hors du périmètre ciblé ignorée(s)")
    for r in wsd.values():  # ports annoncés par WS-Discovery : à sonder même hors liste de ports
        for xa in r["xaddrs"]:
            try:
                pp = urllib.parse.urlsplit(xa)
                announced_port = _url_port(pp)
            except (ValueError, OnvifError):
                notes.append(f"XAddr WS-Discovery invalide ignoré pour {r['ip']}")
                continue
            known = open_ports.get(r["ip"], [])
            if (announced_port and announced_port not in known
                    and tcp_state(r["ip"], announced_port, args.connect_timeout) == "open"):
                open_ports.setdefault(r["ip"], []).append(announced_port)
    log(f"{len(alive)} hôte(s) joignable(s) en TCP, {len(wsd)} réponse(s) WS-Discovery")

    cand = sorted(set(open_ports) | set(wsd), key=lambda x: ipaddress.ip_address(x))
    probe_timeout = min(args.timeout, 4.0)

    def work(ip):
        try:
            return analyze_host(ip, open_ports.get(ip, []), wsd.get(ip), probe_timeout)
        except Exception as e:  # noqa: BLE001 - un équipement bizarre ne doit pas faire échouer tout le scan
            return {"ip": ip, "error": str(e), "wsd": None, "onvif": None, "rtsp": None, "http401": False}

    with ThreadPoolExecutor(max_workers=16) as ex:
        analyzed = list(ex.map(work, cand))
    arp = read_arp()
    devices = []
    for d in analyzed:
        d["kind"] = classify(d)
        if not d["kind"]:
            continue
        d["mac"] = arp.get(d["ip"]) or (d.get("wsd") or {}).get("mac")
        d["vendor"] = vendor_of(d["mac"])
        d.setdefault("detail_status", "skipped")
        devices.append(d)
    if any(d["mac"] for d in devices) and not _OUI:
        notes.append("aucune base de fabricants (OUI) locale : installer le paquet ieee-data pour afficher le "
                     "fabricant déduit de la MAC")
    if any(not d["mac"] for d in devices):
        notes.append("MAC inconnue pour certains équipements (hors du segment réseau local ou ARP non résolu)")
    log(f"{len(devices)} équipement(s) vidéo détecté(s)")

    if not args.no_details:
        todo = [d for d in devices if d.get("onvif")]
        if todo:
            log(f"collecte des détails ONVIF sur {len(todo)} équipement(s)"
                + (" (sans identifiants : accès anonyme)" if not user else ""))
            with ThreadPoolExecutor(max_workers=min(4, len(todo))) as ex:
                list(ex.map(lambda d: device_details(d, args, user, password), todo))
        for d in devices:
            if not d.get("onvif") and d["detail_status"] == "skipped":
                d["detail_status"] = "no_onvif_url"
    return {
        "scan": {"networks": [str(n) for n in nets], "hosts_scanned": len(hosts), "alive_hosts": len(alive),
                 "ports": ports, "duration_s": round(time.monotonic() - t0, 1), "notes": notes,
                 "authenticated": bool(user)},
        "devices": devices,
    }



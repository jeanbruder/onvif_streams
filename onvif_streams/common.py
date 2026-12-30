from __future__ import annotations

#!/usr/bin/env python3
"""
onvif_streams.py - Interroge une caméra ONVIF et liste toutes les informations
disponibles sur ses flux (profils, codecs, résolutions, débits, URI RTSP,
snapshots...) pour les réutiliser dans Frigate / go2rtc.

Dépendances : aucune (bibliothèque standard Python >= 3.8).

Standards réellement utilisés (ONVIF n'est pas défini par des RFC, mais par ses
propres spécifications WSDL/XSD, qui s'appuient sur d'autres normes) :
  - SOAP 1.2 (W3C) au-dessus de HTTP(S)
  - WS-Security UsernameToken, PasswordDigest (OASIS)
  - WS-Discovery (OASIS), SOAP-over-UDP multicast 239.255.255.250:3702
  - HTTP Digest (RFC 7616 / RFC 2617) en repli
  - Services ONVIF : Device (ver10/device), Media (ver10/media, "Media1"),
    Media2 (ver20/media, requis pour H.265)
  - Les URI obtenues sont des URL RTSP (RFC 2326 / RFC 7826)

Recherche automatique (--scan) : WS-Discovery multicast sur chaque interface + sondes unicast,
balayage TCP des ports usuels, GetSystemDateAndTime anonyme (appel pré-authentification de la spécification
Device), OPTIONS RTSP (RFC 2326 / 7826), bannière HTTP, MAC via la table ARP, fabricant via une base OUI locale.
Aucun mot de passe n'est deviné : seuls les identifiants fournis par -u/-P sont envoyés, uniquement aux
équipements ayant répondu en ONVIF, avec un plafond de 3 refus par caméra (anti-verrouillage de compte).

Exemples :
  ./onvif_streams.py --scan -o cameras.txt                   (enregistre le résultat dans un fichier)
  ./onvif_streams.py --scan                                  (sous-réseaux locaux, sans identifiants)
  ./onvif_streams.py --scan 192.168.0.0/24 -u admin --format frigate -o cameras.yml
  ./onvif_streams.py --discover
  ./onvif_streams.py 192.168.1.50 -u admin            (mot de passe demandé)
  ./onvif_streams.py 192.168.1.50 -p 2020 -u cam -P secret --format json
  ./onvif_streams.py 192.168.1.50 -u admin --format frigate --options
  ./onvif_streams.py 192.168.1.50 -u admin --config-list
  ./onvif_streams.py 192.168.1.50 -u admin --ntp 192.168.1.1 --ntp time.cloudflare.com
  ./onvif_streams.py 192.168.1.50 -u admin --set-ip 192.168.1.50/24 --gateway 192.168.1.1
  ./onvif_streams.py 192.168.1.50 -u admin --config-list
  ./onvif_streams.py 192.168.1.50 -u admin --set-hostname camera-entree --set-dns 192.168.1.1
"""

import argparse
import base64
import datetime as dt
import errno
import getpass
import hashlib
import ipaddress
from itertools import islice
import json
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import textwrap
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings

PROGRESS_ENABLED = True

def progress(message):
    """Affiche une étape de traitement sur stderr sans polluer stdout/JSON."""
    if PROGRESS_ENABLED:
        stamp = dt.datetime.now().astimezone().strftime("%H:%M:%S")
        print(f"[{stamp}] [EN COURS] {message}", file=sys.stderr, flush=True)

import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from xml.sax.saxutils import escape

NS = {
    "tds": "http://www.onvif.org/ver10/device/wsdl",
    "trt": "http://www.onvif.org/ver10/media/wsdl",
    "tr2": "http://www.onvif.org/ver20/media/wsdl",
    "timg": "http://www.onvif.org/ver20/imaging/wsdl",
    "tptz": "http://www.onvif.org/ver20/ptz/wsdl",
    "tev": "http://www.onvif.org/ver10/events/wsdl",
    "trc": "http://www.onvif.org/ver10/recording/wsdl",
    "tdio": "http://www.onvif.org/ver10/deviceIO/wsdl",
    "tan": "http://www.onvif.org/ver20/analytics/wsdl",
    "tt": "http://www.onvif.org/ver10/schema",
}
MEDIA1_NS = NS["trt"]
MEDIA2_NS = NS["tr2"]
UTC = dt.timezone.utc

# Certaines caméras mettent identifiant/mot de passe en clair dans l'URI de snapshot.
__version__ = "1.11.0"
SHOW_SECRETS = False
REPAIRED = [0]  # nombre de réponses XML invalides réparées
_SECRET_PARAM = re.compile(r"(?<=[?&])(pass(?:word|wd)?|pwd|user(?:name)?|token)=[^&]*", re.I)


def mask_secrets(uri):
    return _SECRET_PARAM.sub(r"\1=***", uri)


# --------------------------------------------------------------------------
# Utilitaires XML -> structures Python
# --------------------------------------------------------------------------
def strip(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else tag


def to_py(el):
    """Convertit un élément XML en dict/str ; noms sans namespace.
    Attributs -> clés '@nom' ; texte d'un élément à attributs -> '#text'.
    Les éléments répétés deviennent des listes."""
    attrs = {"@" + strip(k): v for k, v in el.attrib.items()}
    kids = list(el)
    if not kids:
        text = (el.text or "").strip()
        if not attrs:
            return text
        d = dict(attrs)
        if text:
            d["#text"] = text
        return d
    groups = {}
    for k in kids:
        groups.setdefault(strip(k.tag), []).append(to_py(k))
    d = dict(attrs)
    for key, vals in groups.items():
        d[key] = vals[0] if len(vals) == 1 else vals
    return d


def aslist(x):
    if x is None or x == "":
        return []
    return x if isinstance(x, list) else [x]


def g(d, *path, default=None):
    cur = d
    for p in path:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur


def txt(x):
    if isinstance(x, dict):
        return x.get("#text")
    return x


def posfloat(x):
    """Nombre strictement positif, sinon None (certaines caméras renvoient -3600 pour un fps)."""
    v = tofloat(x)
    return v if v is not None and v > 0 else None


def toint(x):
    try:
        return int(float(txt(x)))
    except (TypeError, ValueError):
        return None


def tofloat(x):
    try:
        return float(txt(x))
    except (TypeError, ValueError):
        return None



def positive_float(value):
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("valeur numérique attendue") from exc
    if not (0 < result <= 300):
        raise argparse.ArgumentTypeError("la valeur doit être comprise entre 0 et 300 secondes")
    return result


def positive_int(value):
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("entier attendu") from exc
    if result < 1 or result > 65536:
        raise argparse.ArgumentTypeError("la valeur doit être comprise entre 1 et 65536")
    return result


def worker_count(value):
    result = positive_int(value)
    if result > 512:
        raise argparse.ArgumentTypeError("--workers doit être compris entre 1 et 512")
    return result


def port_number(value):
    result = positive_int(value)
    if result > 65535:
        raise argparse.ArgumentTypeError("le port doit être compris entre 1 et 65535")
    return result

# --------------------------------------------------------------------------
# Client SOAP / WS-Security
# --------------------------------------------------------------------------
class OnvifError(Exception):
    pass


class OnvifHttpNotFoundError(OnvifError):
    """HTTP 404 sur un endpoint SOAP ONVIF : port TCP ou chemin à vérifier."""
    def __init__(self, url, operation=None):
        self.url = url
        self.operation = operation
        label = f" pendant {operation}" if operation else ""
        super().__init__(f"HTTP 404{label} sur {url}")


def envelope(body, header=""):
    ns = " ".join(f'xmlns:{k}="{v}"' for k, v in NS.items())
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" {ns}>'
        f"<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )


def wsse_header(user, password, offset):
    nonce = os.urandom(16)
    created = (dt.datetime.now(UTC) + offset).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = base64.b64encode(
        hashlib.sha1(nonce + created.encode() + password.encode()).digest()
    ).decode()
    return (
        '<wsse:Security s:mustUnderstand="1" '
        'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
        'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        "<wsse:UsernameToken>"
        f"<wsse:Username>{escape(user)}</wsse:Username>"
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f"{digest}</wsse:Password>"
        '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f"{base64.b64encode(nonce).decode()}</wsse:Nonce>"
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken></wsse:Security>"
    )


class Client:
    def __init__(self, user, password, timeout=8.0, insecure=False, debug=False):
        self.user, self.password = user, password
        self.timeout, self.debug = timeout, debug
        self.offset = dt.timedelta(0)  # décalage horloge caméra - horloge locale
        self.modes = ["wsse", "digest", "both"] if user else ["none"]
        self.mode = None  # mode d'authentification retenu
        self.last_raw = b""  # dernier corps de réponse (diagnostic)
        self.max_auth_failures = None  # plafond de refus d'authentification (anti-verrouillage de compte)
        self.auth_failures = 0
        self.ctx = make_insecure_ctx() if insecure else ssl.create_default_context()
        # Réutiliser l'opener conserve notamment le challenge HTTP Digest entre les
        # appels SOAP : évite un aller-retour 401 supplémentaire à chaque opération.
        self._openers = {}

    def _opener(self, url, mode):
        # Le gestionnaire Digest est lié à l'URL (realm/path) : ne pas partager
        # son cache entre deux endpoints ou deux caméras.
        key = (mode, url)
        if key not in self._openers:
            handlers = [urllib.request.HTTPSHandler(context=self.ctx)]
            if mode in ("digest", "both"):
                pwm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
                pwm.add_password(None, url, self.user, self.password)
                handlers.append(urllib.request.HTTPDigestAuthHandler(pwm))
            self._openers[key] = urllib.request.build_opener(*handlers)
        return self._openers[key]

    def _post(self, url, action, body, mode):
        header = ""
        if mode in ("wsse", "both"):
            header = wsse_header(self.user, self.password, self.offset)
        data = envelope(body, header).encode()
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": f'application/soap+xml; charset=utf-8; action="{action}"'
            },
        )
        opener = self._opener(url, mode)
        if self.debug:
            print(f">>> [{mode}] {url}\n{body}\n", file=sys.stderr)
        try:
            with opener.open(req, timeout=self.timeout) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as e:
            raise OnvifError(f"connexion impossible vers {url} : {e}")
        self.last_raw = raw
        if self.debug:
            print(f"<<< HTTP {status}\n{raw[:4000].decode(errors='replace')}\n", file=sys.stderr)
        return status, raw

    @staticmethod
    def _parse(raw):
        """Retourne (dict_réponse, texte_faute|None)."""
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            # Certaines caméras (ex. firmware XM) renvoient des '&' non échappés dans les URI RTSP.
            fixed = re.sub(rb"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", b"&amp;", raw)
            try:
                root = ET.fromstring(fixed)
            except ET.ParseError:
                return None, None
            REPAIRED[0] += 1
        body = next((c for c in root if strip(c.tag) == "Body"), None)
        if body is None or not len(body):
            return None, None
        resp = body[0]
        if strip(resp.tag) == "Fault":
            vals = [(e.text or "").strip() for e in resp.iter() if strip(e.tag) == "Value"]
            reasons = [(e.text or "").strip() for e in resp.iter() if strip(e.tag) == "Text"]
            return None, " / ".join(filter(None, vals + reasons)) or "Fault SOAP"
        return to_py(resp), None

    def _exchange(self, url, svc, op, inner, mode):
        action = f"{NS[svc]}/{op}"
        body = f"<{svc}:{op}>{inner}</{svc}:{op}>" if inner else f"<{svc}:{op}/>"
        status, raw = self._post(url, action, body, mode)
        if status == 404:
            raise OnvifHttpNotFoundError(url, op)
        data, fault = self._parse(raw)
        return status, data, fault

    def call(self, url, svc, op, inner=""):
        modes = [self.mode] if self.mode else self.modes
        last = None
        for m in modes:
            if (m != "none" and self.max_auth_failures is not None
                    and self.auth_failures >= self.max_auth_failures):
                raise OnvifError(f"{op} : abandon après {self.auth_failures} refus d'authentification "
                                 "(protection contre le verrouillage du compte)")
            status, data, fault = self._exchange(url, svc, op, inner, m)
            auth_fail = status == 401 or (
                fault and re.search(r"notauthorized|not authorized|authentic", fault, re.I)
            )
            if auth_fail:
                if m != "none":
                    self.auth_failures += 1
                last = OnvifError(f"{op} : authentification refusée (mode {m}) {fault or ''}".strip())
                continue
            if fault:
                raise OnvifError(f"{op} : {fault}")
            if data is None:
                snippet = re.sub(r"\s+", " ", self.last_raw[:300].decode(errors="replace")).strip()
                raise OnvifError(
                    f"{op} : réponse non exploitable (HTTP {status}) : {snippet or 'corps vide'}")
            self.mode = m
            return data if isinstance(data, dict) else {}
        raise last or OnvifError(f"{op} : échec")

    def sync_time(self, url):
        """GetSystemDateAndTime est appelable sans authentification (spec Device).
        Sert à compenser un décalage d'horloge avec la caméra (WS-Security)."""
        status, data, fault = self._exchange(url, "tds", "GetSystemDateAndTime", "", "none")
        if fault or not isinstance(data, dict):
            raise OnvifError(f"GetSystemDateAndTime : {fault or 'réponse vide'}")
        sdt = g(data, "SystemDateAndTime", default={})
        u = g(sdt, "UTCDateTime")
        if u:
            cam = dt.datetime(
                int(g(u, "Date", "Year")), int(g(u, "Date", "Month")), int(g(u, "Date", "Day")),
                int(g(u, "Time", "Hour")), int(g(u, "Time", "Minute")), int(g(u, "Time", "Second")),
                tzinfo=UTC,
            )
            self.offset = cam - dt.datetime.now(UTC)
        return {
            "type": g(sdt, "DateTimeType"),
            "daylight_savings": g(sdt, "DaylightSavings"),
            "timezone": g(sdt, "TimeZone", "TZ"),
            "offset_seconds": round(self.offset.total_seconds(), 1),
        }


# --------------------------------------------------------------------------
# Outils URL
# --------------------------------------------------------------------------
def fmt_host(h):
    return f"[{h}]" if ":" in h and not h.startswith("[") else h


def _url_port(parsed):
    """Accède au port sans laisser une URL malformée interrompre tout le traitement."""
    try:
        return parsed.port
    except ValueError as exc:
        raise OnvifError(f"port invalide dans l'URL : {exc}") from exc


def rehost(xaddr, host):
    """Les caméras annoncent souvent leur IP interne : on se recale sur l'IP jointe."""
    try:
        p = urllib.parse.urlsplit(xaddr)
        port = _url_port(p)
    except (ValueError, OnvifError):
        return xaddr
    if not p.hostname or p.hostname == host:
        return xaddr
    netloc = fmt_host(host) + (f":{port}" if port else "")
    return urllib.parse.urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment))


def clean_uri(uri, cam_host, force_host):
    """Retire d'éventuels identifiants intégrés et corrige un hôte aberrant."""
    notes = []
    try:
        p = urllib.parse.urlsplit(uri)
        port = _url_port(p)
    except (ValueError, OnvifError) as exc:
        return uri, [f"URI invalide ignorée : {exc}"]
    host = p.hostname or cam_host
    if p.username:
        notes.append("identifiants intégrés par la caméra dans l'URI : retirés")
    if host != cam_host:
        if force_host or host in ("0.0.0.0", "127.0.0.1", "localhost"):
            notes.append(f"hôte {host} remplacé par {cam_host}")
            host = cam_host
        else:
            notes.append(f"hôte annoncé ({host}) différent de l'adresse interrogée (NAT/VLAN ?)")
    netloc = fmt_host(host) + (f":{port}" if port else "")
    return urllib.parse.urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment)), notes


# --------------------------------------------------------------------------
# WS-Discovery
# --------------------------------------------------------------------------
def make_insecure_ctx():
    """Contexte TLS sans vérification de certificat, tolérant envers les vieux firmwares
    (TLS 1.0, chiffrements faibles). Réservé aux sondages LAN et à --insecure."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx




# Constantes partagées
_SKIP_IFACE = re.compile(r"^(lo|docker\d*|veth.*|br-.*|virbr.*|cni.*|flannel.*|cali.*|kube.*)$")

OUI_FILES = [
    "/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt", "/usr/share/misc/oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes", "/usr/share/wireshark/manuf", "/usr/share/arp-scan/ieee-oui.txt",
]

_OUI = {}

_OUI_LOADED = [False]

WSD_ADDR = ("239.255.255.250", 3702)

DEFAULT_SCAN_PORTS = [80, 443, 554, 2020, 5000, 8000, 8080, 8081, 8443, 8554, 8899]

RTSP_PORTS = (554, 8554)

TLS_PORTS = (443, 8443)

WEB_PORTS = (80, 443, 8080, 8000, 8081, 8443)

MAX_AUTH_FAILURES = 3  # refus d'authentification tolérés par caméra (anti-verrouillage de compte)

TEST_STATUS = {
    "PASS": "VALIDÉ",
    "PARTIAL": "PARTIEL",
    "ANNOUNCED": "ANNONCÉ",
    "FAIL": "ÉCHEC",
    "UNAVAILABLE": "NON DISPONIBLE",
    "MANUAL": "À CONFIRMER",
    "NOT_TESTED": "NON TESTÉ",
}

DETAIL_MSG = {
    "auth_required": "authentification requise : relancer avec -u/-P pour obtenir flux et URI RTSP",
    "auth_refused": "authentification refusée (identifiants ou droits du compte) : arrêt sans insister, "
                    "pour éviter un verrouillage",
    "partial_auth": "authentification refusée en cours de collecte : résultats partiels",
    "no_onvif_url": "ONVIF non joignable (port inconnu, filtré ou ONVIF désactivé) : détails indisponibles",
    "skipped": "détails non collectés (--no-details)",
}

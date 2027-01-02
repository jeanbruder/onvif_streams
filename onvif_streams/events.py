"""Abonnement aux événements ONVIF (détection de mouvement) : PullPoint et Subscribe (push).

Spécification : ONVIF Event Service (ver10/events) fondé sur WS-BaseNotification et WS-Topics (OASIS).

Deux façons de recevoir les événements d'une caméra :

* PullPoint (recommandé) : le client appelle CreatePullPointSubscription sur l'URL du service
  Events ; la caméra renvoie l'adresse d'un abonnement temporaire sur lequel le client interroge
  régulièrement PullMessages, puis Renew (prolongation) et Unsubscribe (arrêt). Seules des
  connexions sortantes vers la caméra sont nécessaires : aucun pare-feu à ouvrir.
* Push (WS-BaseNotification Subscribe) : le client fournit une URL de rappel ; la caméra y envoie
  des requêtes HTTP POST (Notify). La caméra doit pouvoir joindre cette URL (pare-feu, NAT, Docker).
"""
from __future__ import annotations

import http.server
import socket
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

from .common import aslist, g, progress, rehost, strip, to_py

TOPIC_DIALECT = "http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet"
TOPICS_NS = "http://www.onvif.org/ver10/topics"
# Noms d'éléments de données qui portent l'état « mouvement en cours » selon les constructeurs.
STATE_ITEMS = {"ismotion", "state", "motion", "ismotionalarm", "alarm"}
SUBSCRIPTION_TTL = "PT1M"
MAX_NOTIFY_BYTES = 1_000_000
MAX_KEPT = 200  # notifications conservées dans le rapport ; les suivantes sont seulement comptées


# --------------------------------------------------------------------------
# Lecture des notifications
# --------------------------------------------------------------------------


def _text(node):
    if isinstance(node, dict):
        return str(node.get("#text", "")).strip()
    return str(node or "").strip()


def _items(node):
    """Convertit les <SimpleItem Name= Value=/> d'un bloc Source/Data en dictionnaire."""
    out = {}
    if isinstance(node, dict):
        for item in aslist(node.get("SimpleItem")):
            if isinstance(item, dict) and item.get("@Name") is not None:
                out[str(item["@Name"])] = str(item.get("@Value", ""))
    return out


def parse_notification(item):
    """Extrait d'un NotificationMessage : topic, heure UTC, opération, source et données."""
    message = g(item, "Message", "Message")
    if not isinstance(message, dict):
        message = g(item, "Message") if isinstance(g(item, "Message"), dict) else {}
    return {
        "topic": _text(g(item, "Topic")),
        "utc_time": message.get("@UtcTime"),
        "operation": message.get("@PropertyOperation"),
        "source": _items(message.get("Source")),
        "data": _items(message.get("Data")),
    }


def motion_state(parsed):
    """True/False si la notification porte un état de mouvement, None sinon."""
    for name, value in parsed.get("data", {}).items():
        if name.lower() in STATE_ITEMS:
            return value.strip().lower() in ("true", "1", "on", "yes")
    return None


# --------------------------------------------------------------------------
# Topics
# --------------------------------------------------------------------------


def clean_topics(paths):
    """Ramène les chemins de GetEventProperties aux seuls topics (sans la description des champs)."""
    topics = set()
    for path in paths:
        path = path.split("/MessageDescription")[0].strip("/")
        if path and "SimpleItemDescription" not in path:
            topics.add(path)
    return sorted(topics)


def motion_topics(paths):
    return [t for t in clean_topics(paths) if "motion" in t.lower()]


def _topic_expression(topics):
    expression = "|".join(f"tns1:{t}" for t in topics)
    return (f'<wsnt:TopicExpression Dialect="{TOPIC_DIALECT}" xmlns:tns1="{TOPICS_NS}">'
            f"{escape(expression)}</wsnt:TopicExpression>")


def _call(cl, url, svc, op, inner=""):
    from .common import OnvifError
    try:
        return cl.call(url, svc, op, inner), None
    except OnvifError as exc:
        return None, str(exc)


def _subscription_address(data, event_url):
    address = _text(g(data, "SubscriptionReference", "Address"))
    if not address:
        return None
    return rehost(address, urllib.parse.urlsplit(event_url).hostname)


def _record(info, parsed):
    """Compte la notification, retient les premières et note si un état de mouvement a été vu."""
    info["message_count"] += 1
    if len(info["messages"]) < MAX_KEPT:
        info["messages"].append(parsed)
    state = motion_state(parsed)
    if state is not None:
        info["states_seen"] = True
        info["motion_seen"] = info["motion_seen"] or state


# --------------------------------------------------------------------------
# Mode PullPoint
# --------------------------------------------------------------------------


def pullpoint_session(cl, event_url, topics, window):
    """Crée un abonnement PullPoint temporaire, l'écoute `window` secondes puis le ferme.

    Retourne un dictionnaire : URL utilisées, notifications reçues et résultat de chaque opération.
    Aucun réglage de la caméra n'est modifié : l'abonnement expire de lui-même après une minute.
    """
    info = {"mode": "pullpoint", "event_url": event_url, "filter_topics": list(topics), "filtered": bool(topics),
            "filter_fallback": None, "subscription_url": None, "created": False, "messages": [],
            "message_count": 0, "motion_seen": False, "states_seen": False,
            "errors": [], "sync": None, "renew": None, "unsubscribe": None}
    ttl = f"<tev:InitialTerminationTime>{SUBSCRIPTION_TTL}</tev:InitialTerminationTime>"
    progress("Abonnement PullPoint : création (CreatePullPointSubscription)")
    flt = f"<tev:Filter>{_topic_expression(topics)}</tev:Filter>" if topics else ""
    sub, err = _call(cl, event_url, "tev", "CreatePullPointSubscription", flt + ttl)
    if err and topics:
        # Certaines caméras refusent le filtre de topics : nouvel essai sans filtre.
        info["filter_fallback"] = err
        info["filtered"] = False
        sub, err = _call(cl, event_url, "tev", "CreatePullPointSubscription", ttl)
    if err:
        info["errors"].append("CreatePullPointSubscription : " + err)
        return info
    address = _subscription_address(sub, event_url)
    if not address:
        info["errors"].append("CreatePullPointSubscription : réponse sans adresse d'abonnement exploitable")
        return info
    info["subscription_url"], info["created"] = address, True
    pull_limit = max(1, int(getattr(cl, "timeout", 8)) - 2)
    try:
        progress("Abonnement PullPoint : demande de l'état courant (SetSynchronizationPoint)")
        _, err = _call(cl, address, "tev", "SetSynchronizationPoint")
        info["sync"] = err or "ok"
        deadline = time.monotonic() + max(1, window)
        renewed = False
        while time.monotonic() < deadline:
            remaining = max(1, min(5, pull_limit, int(deadline - time.monotonic())))
            progress("Abonnement PullPoint : lecture des notifications (PullMessages)")
            data, err = _call(cl, address, "tev", "PullMessages",
                              f"<tev:Timeout>PT{remaining}S</tev:Timeout><tev:MessageLimit>50</tev:MessageLimit>")
            if err:
                info["errors"].append("PullMessages : " + err)
                break
            batch = [x for x in aslist(g(data, "NotificationMessage")) if isinstance(x, dict)]
            for raw_message in batch:
                _record(info, parse_notification(raw_message))
            if not renewed:
                renewed = True
                progress("Abonnement PullPoint : prolongation (Renew)")
                _, err = _call(cl, address, "wsnt", "Renew",
                               f"<wsnt:TerminationTime>{SUBSCRIPTION_TTL}</wsnt:TerminationTime>")
                info["renew"] = err or "ok"
            if info["motion_seen"]:
                break  # mouvement confirmé : inutile d'attendre la fin de la fenêtre
            time.sleep(0.2 if not batch else 0.1)  # une caméra qui répond sans attendre ne doit pas être martelée
    finally:
        progress("Abonnement PullPoint : fermeture (Unsubscribe)")
        _, err = _call(cl, address, "wsnt", "Unsubscribe")
        info["unsubscribe"] = err or "ok"
    return info


# --------------------------------------------------------------------------
# Mode push (Subscribe + URL de rappel)
# --------------------------------------------------------------------------


def local_ip_toward(host):
    """Adresse IPv4 locale qui serait utilisée pour joindre `host` (aucun paquet n'est émis)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((host, 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


def _read_body(handler):
    """Corps de la requête, Content-Length ou chunked, plafonné à MAX_NOTIFY_BYTES."""
    if "chunked" in (handler.headers.get("Transfer-Encoding") or "").lower():
        body = b""
        while True:
            size = int(handler.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                handler.rfile.readline()
                return body
            body += handler.rfile.read(size)
            handler.rfile.readline()
            if len(body) > MAX_NOTIFY_BYTES:
                raise ValueError("notification trop volumineuse")
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0 or length > MAX_NOTIFY_BYTES:
        raise ValueError("taille de notification invalide")
    return handler.rfile.read(length)


def notifications_from_xml(raw):
    """Liste des NotificationMessage (analysés) contenus dans un Notify reçu."""
    root = ET.fromstring(raw)
    return [parse_notification(to_py(el)) for el in root.iter() if strip(el.tag) == "NotificationMessage"]


class PushReceiver:
    """Mini serveur HTTP qui reçoit les Notify de la caméra, et d'elle seule, pendant le test."""

    def __init__(self, bind_ip, port, camera_ip):
        self.messages, self.rejected, self.errors = [], 0, []
        self.camera_ip = camera_ip
        self._lock = threading.Lock()
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                if self.client_address[0] != receiver.camera_ip:
                    with receiver._lock:
                        receiver.rejected += 1
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                try:
                    notes = notifications_from_xml(_read_body(self))
                    status = 200
                except (ValueError, ET.ParseError) as exc:
                    notes, status = [], 400
                    with receiver._lock:
                        receiver.errors.append(str(exc))
                with receiver._lock:
                    room = MAX_KEPT * 5 - len(receiver.messages)
                    receiver.messages.extend(notes[:max(0, room)])
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer((bind_ip, port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def snapshot(self):
        with self._lock:
            return list(self.messages)


def push_session(cl, event_url, topics, window, callback_host=None, callback_port=0, camera_ip=None):
    """Abonnement Subscribe avec URL de rappel locale ; écoute `window` secondes puis Unsubscribe."""
    camera_ip = camera_ip or socket.gethostbyname(urllib.parse.urlsplit(event_url).hostname)
    local_ip = local_ip_toward(camera_ip)
    host = callback_host or local_ip
    # Adresse donnée par l'utilisateur différente de l'interface locale (NAT, Docker) : écoute sur toutes
    # les interfaces, mais seules les requêtes venant de la caméra sont acceptées.
    bind_ip = local_ip if host == local_ip else "0.0.0.0"  # noqa: S104
    info = {"mode": "push", "event_url": event_url, "filter_topics": list(topics), "filtered": bool(topics),
            "subscription_url": None, "created": False, "messages": [], "errors": [], "unsubscribe": None,
            "message_count": 0, "motion_seen": False, "states_seen": False,
            "callback_url": None, "rejected": 0}
    try:
        receiver = PushReceiver(bind_ip, callback_port, camera_ip)
    except OSError as exc:
        info["errors"].append(f"écoute locale impossible sur {bind_ip}:{callback_port} : {exc}")
        return info
    callback = f"http://{host}:{receiver.port}/onvif-events"
    info["callback_url"] = callback
    receiver.start()
    address = None
    try:
        flt = f"<wsnt:Filter>{_topic_expression(topics)}</wsnt:Filter>" if topics else ""
        inner = (f"<wsnt:ConsumerReference><wsa:Address>{escape(callback)}</wsa:Address></wsnt:ConsumerReference>"
                 f"{flt}<wsnt:InitialTerminationTime>{SUBSCRIPTION_TTL}</wsnt:InitialTerminationTime>")
        progress(f"Abonnement push : Subscribe avec l'URL de rappel {callback}")
        sub, err = _call(cl, event_url, "wsnt", "Subscribe", inner)
        if err:
            info["errors"].append("Subscribe : " + err)
            return info
        address = _subscription_address(sub, event_url)
        info["subscription_url"], info["created"] = address, True
        deadline = time.monotonic() + max(1, window)
        while time.monotonic() < deadline:
            if any(motion_state(m) for m in receiver.snapshot()):
                break
            time.sleep(0.2)
        for parsed in receiver.snapshot():
            _record(info, parsed)
    finally:
        if address:
            progress("Abonnement push : fermeture (Unsubscribe)")
            _, err = _call(cl, address, "wsnt", "Unsubscribe")
            info["unsubscribe"] = err or "ok"
        receiver.stop()
        info["rejected"] = receiver.rejected
        info["errors"].extend(receiver.errors)
    return info


# --------------------------------------------------------------------------
# Explication des URL à utiliser
# --------------------------------------------------------------------------


def build_guide(pull, push, topics):
    """Phrases décrivant quelles URL et quelles opérations utiliser pour s'abonner à la caméra."""
    lines = []
    event_url = (pull or push or {}).get("event_url")
    if event_url:
        lines.append(f"URL du service Events (création de tout abonnement) : {event_url}")
    if topics:
        lines.append("Topic(s) de mouvement à demander : " + " | ".join(f"tns1:{t}" for t in topics)
                     + f" (dialecte {TOPIC_DIALECT}).")
    else:
        lines.append("Aucun topic de mouvement annoncé : lister les topics avec --test-events, puis en choisir un "
                     "avec --event-topic.")
    if pull:
        sub = pull.get("subscription_url") or "adresse renvoyée par la caméra"
        lines += [
            "Mode PullPoint (recommandé, connexions sortantes uniquement) :",
            f"  1. POST CreatePullPointSubscription sur {event_url}",
            f"  2. la réponse (SubscriptionReference) donne l'adresse de l'abonnement, temporaire : {sub}",
            "  3. POST PullMessages sur cette adresse, en boucle (Timeout PT5S, MessageLimit 50)",
            "  4. POST Renew sur la même adresse avant l'expiration (ici 1 minute ; choisir une durée plus longue)",
            "  5. POST Unsubscribe sur la même adresse à l'arrêt du programme",
        ]
    if push and push.get("callback_url"):
        lines += [
            "Mode push (Subscribe) :",
            f"  URL de rappel fournie à la caméra : {push['callback_url']}",
            "  La caméra doit pouvoir joindre cette adresse : ouvrir le port dans le pare-feu ; dans Docker en réseau "
            "bridge, utiliser l'adresse de l'hôte avec --callback-host et publier le port.",
        ]
    lines += [
        "Lecture d'une notification : topic, heure UTC, PropertyOperation (Initialized = état courant à "
        "l'abonnement, Changed = changement), puis la donnée IsMotion = true (mouvement) ou false (repos).",
        "Les identifiants ONVIF (WS-Security) doivent accompagner chaque requête, y compris PullMessages.",
        "À ma connaissance, Frigate analyse lui-même le flux vidéo et n'utilise ONVIF que pour le PTZ : ces "
        "événements servent à d'autres logiciels (Home Assistant, Scrypted, Gladys, scripts).",
    ]
    return lines

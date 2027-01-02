from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from xml.sax.saxutils import escape

from .common import (
    OnvifError,
    TEST_STATUS,
    UTC,
    __version__,
    aslist,
    g,
    progress,
    rehost,
    tofloat,
    txt,
)
from . import events
from .management import _flatten

# --------------------------------------------------------------------------
# Moteur générique de validation des capacités
# --------------------------------------------------------------------------


def test_result(family, name, status, detail="", evidence=None, level=None):
    # Trois niveaux de preuve indépendants du statut de résultat :
    # DÉCLARÉ (annonce ONVIF), ACCESSIBLE (opération répond), VALIDÉ (événement réel observé).
    if level is None:
        if status == "ANNOUNCED":
            level = "DECLARED"
        elif status == "PASS":
            level = "ACCESSIBLE"
        else:
            level = "INCONCLUSIVE"
    level_label = {"DECLARED": "DÉCLARÉ", "ACCESSIBLE": "ACCESSIBLE",
                   "VALIDATED": "VALIDÉ", "INCONCLUSIVE": "NON ÉTABLI"}[level]
    return {"family": family, "name": name, "status": status,
            "status_label": TEST_STATUS.get(status, status), "level": level,
            "level_label": level_label, "detail": detail, "evidence": evidence or []}


def _rtsp_request(uri, method, headers=None, timeout=4.0, credentials=None):
    """Requête RTSP, avec reprise Basic/Digest après challenge si identifiants fournis."""
    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme.lower() != "rtsp" or not parsed.hostname:
        return {"status": None, "error": "URI RTSP invalide"}
    port = parsed.port or 554
    target = urllib.parse.urlunsplit(("rtsp", parsed.netloc, parsed.path or "/", parsed.query, ""))
    base_headers = {"CSeq": "1", "User-Agent": f"onvif_streams/{__version__}"}
    if method == "DESCRIBE":
        base_headers["Accept"] = "application/sdp"
    if headers:
        base_headers.update(headers)

    def exchange(extra_headers=None):
        hdr = dict(base_headers)
        hdr.update(extra_headers or {})
        payload = f"{method} {target} RTSP/1.0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr.items()) + "\r\n"
        try:
            with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(payload.encode("utf-8"))
                chunks, total = [], 0
                while total < 1024 * 1024:
                    try:
                        block = sock.recv(65536)
                    except socket.timeout:
                        break
                    if not block:
                        break
                    chunks.append(block)
                    total += len(block)
                    joined = b"".join(chunks)
                    if b"\r\n\r\n" in joined:
                        head, body = joined.split(b"\r\n\r\n", 1)
                        m = re.search(rb"(?im)^Content-Length:\s*(\d+)", head)
                        if not m or len(body) >= int(m.group(1)):
                            break
            raw = b"".join(chunks)
            head, _, body = raw.partition(b"\r\n\r\n")
            lines = head.decode("latin-1", "replace").split("\r\n")
            first = lines[0] if lines else ""
            m = re.match(r"RTSP/\d\.\d\s+(\d+)", first)
            response_headers = {}
            for line in lines[1:]:
                k, sep, v = line.partition(":")
                if sep:
                    response_headers[k.strip().lower()] = v.strip()
            return {"status": int(m.group(1)) if m else None, "status_line": first,
                    "headers": response_headers, "body": body.decode("utf-8", "replace")}
        except (OSError, socket.timeout, ValueError) as exc:
            return {"status": None, "error": str(exc)}

    result = exchange()
    if result.get("status") != 401 or not credentials or not all(credentials):
        return result
    challenge = result.get("headers", {}).get("www-authenticate", "")
    username, password = credentials
    if challenge.lower().startswith("basic"):
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        return exchange({"Authorization": f"Basic {token}"})
    if challenge.lower().startswith("digest"):
        # Parsing explicite pour gérer valeurs entre guillemets et non citées.
        params = {}
        for match in re.finditer(r'([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^,\s]+))', challenge):
            params[match.group(1).lower()] = match.group(2) or match.group(3)
        realm, nonce = params.get("realm"), params.get("nonce")
        qops = params.get("qop", "")
        if not realm or not nonce or (qops and "auth" not in [q.strip() for q in qops.lower().split(",")]):
            return result
        # RFC 2617 §3.2.2 : « uri » est le Request-URI de la requête, soit l'URL RTSP absolue.
        digest_uri = target
        ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
        ha2 = hashlib.md5(f"{method}:{digest_uri}".encode()).hexdigest()
        if qops:
            qop, nc, cnonce = "auth", "00000001", os.urandom(8).hex()
            response = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
            auth = (f'Digest username="{username}", realm="{realm}", nonce="{nonce}", '
                    f'uri="{digest_uri}", algorithm=MD5, response="{response}", qop={qop}, '
                    f'nc={nc}, cnonce="{cnonce}"')
        else:
            response = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
            auth = (f'Digest username="{username}", realm="{realm}", nonce="{nonce}", '
                    f'uri="{digest_uri}", algorithm=MD5, response="{response}"')
        return exchange({"Authorization": auth})
    return result


def _sdp_summary(sdp):
    tracks, current = [], None
    for raw in (sdp or "").splitlines():
        line = raw.strip()
        if line.startswith("m="):
            parts = line[2:].split()
            current = {"media": parts[0] if parts else "unknown", "port": parts[1] if len(parts)>1 else None,
                       "formats": parts[3:] if len(parts)>3 else [], "rtpmap": [], "attributes": []}
            tracks.append(current)
        elif current is not None and line.startswith("a="):
            current["attributes"].append(line[2:])
            if line.lower().startswith("a=rtpmap:"):
                current["rtpmap"].append(line[9:])
    audio = [t for t in tracks if t["media"].lower() == "audio"]
    video = [t for t in tracks if t["media"].lower() == "video"]
    backchannel = []
    for t in audio:
        attrs = [a.lower() for a in t["attributes"]]
        # Dans le SDP émis par la caméra, recvonly indique qu'elle peut recevoir
        # l'audio du client ; sendonly correspond normalement au microphone caméra.
        if any("backchannel" in a for a in attrs) or any(a in ("recvonly", "sendrecv") for a in attrs):
            backchannel.append({"rtpmap": t["rtpmap"], "attributes": t["attributes"]})
    return {"tracks": tracks, "audio_tracks": len(audio), "video_tracks": len(video),
            "audio_codecs": [x for t in audio for x in t["rtpmap"]],
            "backchannel_candidates": backchannel}


def _service_map(rep):
    return rep.get("services", {}) if isinstance(rep.get("services"), dict) else {}


def _rtsp_credentials_for_target(cl, rep, uri):
    """Ne transmet jamais les identifiants ONVIF à un hôte RTSP différent de la cible."""
    try:
        rtsp_host = (urllib.parse.urlsplit(uri).hostname or "").lower().rstrip(".")
        target_host = str(rep.get("target") or "").lower().rstrip(".")
    except ValueError:
        return None
    if rtsp_host and target_host and rtsp_host == target_host and cl.user and cl.password:
        return (cl.user, cl.password)
    return None


def _find_service(services, suffix):
    for ns, info in services.items():
        if ns.rstrip("/").endswith(suffix):
            return info.get("xaddr")
    return None


def _soap_test(cl, endpoint, svc, op, inner=""):
    if not endpoint:
        return None, "service non annoncé"
    try:
        return cl.call(endpoint, svc, op, inner), None
    except OnvifError as exc:
        return None, str(exc)


def _collect_event_topics(cl, event_url):
    data, error = _soap_test(cl, event_url, "tev", "GetEventProperties")
    if error:
        return [], error
    topics = []
    root = data.get("TopicSet", data)

    def walk(node, prefix=""):
        # Un topic est un nœud marqué wstop:topic="true" ou décrit par un MessageDescription ; ses
        # feuilles ne portent que des attributs, d'où l'impossibilité de ne retenir que les feuilles à texte.
        if isinstance(node, list):
            for item in node:
                walk(item, prefix)
            return
        if not isinstance(node, dict):
            if prefix:
                topics.append(prefix)
            return
        if prefix and (str(node.get("@topic", "")).lower() == "true" or "MessageDescription" in node):
            topics.append(prefix)
        for key, value in node.items():
            if key.startswith("@") or key in ("MessageDescription", "#text"):
                continue
            walk(value, f"{prefix}/{key}" if prefix else key)

    walk(root)
    return sorted(set(topics)), None


def _category_for_detection(text):
    value = (text or "").lower()
    aliases = {
        "human": ("human", "person", "people", "pedestrian", "humanshape"),
        "animal": ("animal", "pet", "dog", "cat", "livestock"),
        "vehicle": ("vehicle", "car", "truck", "bus", "motorcycle", "bicycle"),
        "face": ("face", "facial"),
        "motion": ("motion", "movement", "cellmotion"),
        "intrusion": ("intrusion", "tripwire", "linecross", "perimeter"),
        "occupancy": ("occupancy", "loiter", "presence"),
    }
    found = [category for category, words in aliases.items() if any(word in value for word in words)]
    return found or ["vendor_specific"]


def _event_subscription_test(cl, event_url, window=0, label="Écoute événements"):
    """Crée un PullPoint temporaire et collecte les notifications sans modifier les réglages."""
    progress(f"Événements : création de la souscription temporaire PullPoint ({label})")
    sub, error = _soap_test(cl, event_url, "tev", "CreatePullPointSubscription",
                            "<tev:InitialTerminationTime>PT2M</tev:InitialTerminationTime>")
    if error:
        return test_result("events", label, "PARTIAL", "Souscription PullPoint impossible : " + error)
    address = txt(g(sub, "SubscriptionReference", "Address"))
    if not address:
        return test_result("events", label, "PARTIAL", "Réponse de souscription sans adresse exploitable.", [sub])
    address = rehost(address, urllib.parse.urlsplit(event_url).hostname)
    messages, failures = [], []
    deadline = time.monotonic() + max(1, window)
    try:
        while time.monotonic() < deadline:
            remaining = max(1, min(5, int(deadline - time.monotonic())))
            inner = f"<tev:Timeout>PT{remaining}S</tev:Timeout><tev:MessageLimit>50</tev:MessageLimit>"
            progress("Événements : attente et lecture des notifications (PullMessages)")
            data, err = _soap_test(cl, address, "tev", "PullMessages", inner)
            if err:
                failures.append(err)
                break
            batch = aslist(data.get("NotificationMessage"))
            messages.extend(x for x in batch if isinstance(x, dict))
            if not batch:
                time.sleep(0.2)
    finally:
        progress("Événements : fermeture de la souscription PullPoint")
        _soap_test(cl, address, "wsnt", "Unsubscribe")
    evidence = []
    for item in messages:
        topic = txt(g(item, "Topic", default="")) or ""
        cats = _category_for_detection(topic + " " + json.dumps(item, ensure_ascii=False))
        evidence.append({"topic": topic, "categories": cats,
                         "message": _flatten(item)[:30]})
    if failures and not messages:
        return test_result("events", label, "PARTIAL", "Souscription créée mais lecture impossible : " + failures[0], evidence)
    if messages:
        return test_result("events", label, "PASS", f"{len(messages)} notification(s) reçue(s).", evidence,
                           level="VALIDATED")
    if window > 0:
        return test_result("events", label, "MANUAL", f"Aucune notification reçue pendant {window}s. Provoquer un événement dans le champ pendant l'écoute.", evidence)
    return test_result("events", label, "ANNOUNCED", "Souscription PullPoint créée et fermée ; aucune stimulation réalisée.", evidence)


def test_video(cl, rep):
    progress("Test vidéo : regroupement des URI RTSP et vérification OPTIONS/DESCRIBE/SDP")
    results = []
    streams = rep.get("streams", [])
    if not streams:
        return [test_result("video", "Profils et flux vidéo", "UNAVAILABLE", "Aucun profil vidéo exploitable découvert.")]

    # Media1 et Media2 exposent parfois exactement le même flux : ne pas sonder
    # plusieurs fois une URI identique, mais conserver la liste des profils concernés.
    grouped = {}
    for stream in streams:
        uri = stream.get("rtsp_uri_raw") or stream.get("rtsp_uri")
        if not uri:
            results.append(test_result("video", f"RTSP {stream.get('name') or stream.get('token')}", "PARTIAL",
                                       "Profil ONVIF présent, mais GetStreamUri n'a pas fourni d'URI."))
            continue
        grouped.setdefault(uri, []).append(stream)

    for uri, aliases in grouped.items():
        stream = next((x for x in aliases if x.get("api") == "media2"), aliases[0])
        alias_names = sorted({f"{x.get('api')}:{x.get('name') or x.get('token')}" for x in aliases})
        title = " / ".join(alias_names)
        progress(f"Vidéo : test du flux {title} — OPTIONS puis DESCRIBE et analyse SDP")
        credentials = _rtsp_credentials_for_target(cl, rep, uri)
        opt = _rtsp_request(uri, "OPTIONS", timeout=rep.get("timeout", 4), credentials=credentials)
        desc = _rtsp_request(uri, "DESCRIBE", {"CSeq": "2"}, timeout=rep.get("timeout", 4), credentials=credentials)
        code = desc.get("status")
        if code == 200:
            summary = _sdp_summary(desc.get("body", ""))
            advertised = (stream.get("video") or {}).get("codec", "")
            video_codecs = [codec.split(" ", 1)[-1].split("/", 1)[0].upper()
                            for track in summary["tracks"] if track["media"] == "video" for codec in track["rtpmap"]]
            expected = "H265" if str(advertised).upper() in ("H265", "HEVC") else "H264" if str(advertised).upper() == "H264" else None
            codec_match = bool(expected and any(expected in codec for codec in video_codecs))
            status = "FAIL" if not summary["video_tracks"] else "PASS" if (codec_match or not expected) else "PARTIAL"
            codec_detail = f"Codec configuré={advertised or '?'} ; codecs SDP={', '.join(video_codecs) or 'non identifiés'}"
            detail = (f"DESCRIBE accepté ; SDP disponible avec {summary['video_tracks']} piste(s) vidéo et "
                      f"{summary['audio_tracks']} piste(s) audio. {codec_detail}. "
                      "Cela valide l'accès RTSP/SDP, pas encore le décodage RTP ni la stabilité.")
            results.append(test_result("video", f"Flux RTSP {title}", status, detail,
                [{"OPTIONS": opt.get("status_line", opt.get("error")), "DESCRIBE": desc.get("status_line"),
                  "SDP": summary, "profiles": alias_names}]))
        elif code == 401:
            results.append(test_result("video", f"Flux RTSP {title}", "PARTIAL",
                "Le serveur RTSP répond mais exige une authentification ; le flux n'a pas pu être décrit avec les identifiants disponibles.",
                [{"OPTIONS": opt.get("status_line"), "DESCRIBE": desc.get("status_line"), "profiles": alias_names}]))
        elif code is not None:
            results.append(test_result("video", f"Flux RTSP {title}", "FAIL",
                f"Réponse RTSP inattendue : {desc.get('status_line')}",
                [{"OPTIONS": opt.get("status_line"), "DESCRIBE": desc.get("status_line"), "profiles": alias_names}]))
        else:
            results.append(test_result("video", f"Flux RTSP {title}", "PARTIAL",
                "URI découverte, mais test RTSP impossible : " + str(desc.get("error")),
                [{"profiles": alias_names}]))

    option_evidence = []
    for key, value in (rep.get("raw", {}) or {}).items():
        if "video_encoder_options" in key and value:
            option_evidence.append({"source": key, "options": value})
    if option_evidence:
        results.append(test_result("video", "Codecs et paramètres annoncés", "ANNOUNCED",
            "Options de résolution, codec, cadence et débit retournées par les services Media ; elles ne sont pas toutes testées sur le flux actif.", option_evidence))
    return results


def test_audio(cl, rep, duplex=False, window=0):
    progress("Test audio : interrogation des sources, sorties et configurations ONVIF")
    results, evidence = [], []
    services = _service_map(rep)
    endpoints = [("trt", _find_service(services, "/ver10/media/wsdl")),
                 ("tr2", _find_service(services, "/ver20/media/wsdl")),
                 ("tdio", _find_service(services, "/ver10/deviceIO/wsdl"))]
    seen = set()
    for svc, endpoint in endpoints:
        if not endpoint: continue
        for op in ("GetAudioSources", "GetAudioOutputs", "GetAudioEncoderConfigurations",
                   "GetAudioDecoderConfigurations", "GetAudioSourceConfigurations", "GetAudioOutputConfigurations"):
            key = (svc, op)
            if key in seen: continue
            seen.add(key)
            progress(f"Audio : appel ONVIF {op} ({svc})")
            data, error = _soap_test(cl, endpoint, svc, op)
            if error:
                evidence.append({"service": svc, "operation": op, "status": "unavailable", "detail": error})
            else:
                evidence.append({"service": svc, "operation": op, "data": data})
    sources = [e for e in evidence if e.get("operation") == "GetAudioSources" and e.get("data")]
    outputs = [e for e in evidence if e.get("operation") == "GetAudioOutputs" and e.get("data")]
    src_count = sum(len(aslist(e["data"].get("AudioSources"))) for e in sources)
    out_count = sum(len(aslist(e["data"].get("AudioOutputs"))) for e in outputs)
    # Interroge les options d'encodeur audio à partir des tokens réellement exposés.
    for svc, endpoint, profiles_key, prefix in (
            ("trt", _find_service(services, "/ver10/media/wsdl"), "media1_profiles", "trt"),
            ("tr2", _find_service(services, "/ver20/media/wsdl"), "media2_profiles", "tr2")):
        for profile in aslist(g(rep, "raw", profiles_key, default=[])):
            config = g(profile, "AudioEncoderConfiguration") or g(profile, "Configurations", "AudioEncoder")
            token = g(config, "@token") if isinstance(config, dict) else None
            if endpoint and token:
                inner = f"<{prefix}:ConfigurationToken>{escape(str(token))}</{prefix}:ConfigurationToken>"
                progress(f"Audio : lecture des options encodeur ({svc}, profil {token})")
                data, err = _soap_test(cl, endpoint, svc, "GetAudioEncoderConfigurationOptions", inner)
                evidence.append({"service": svc, "operation": "GetAudioEncoderConfigurationOptions",
                                 "token": token, "data": data} if not err else
                                {"service": svc, "operation": "GetAudioEncoderConfigurationOptions",
                                 "token": token, "status": "unavailable", "detail": err})
    sdp_tracks = []
    # URI brute (non masquée, conservée en mémoire) : la version masquée contient « *** » à la place
    # du mot de passe et échouerait sur les caméras qui placent leurs identifiants dans l'URI.
    # Media1 et Media2 exposent souvent la même URI : un seul sondage par URI distincte.
    probed_uris = {}
    for stream in rep.get("streams", []):
        uri = stream.get("rtsp_uri_raw") or stream.get("rtsp_uri")
        if uri:
            probed_uris.setdefault(uri, stream)
    for uri, stream in probed_uris.items():
        progress(f"Audio : inspection des pistes SDP du flux {stream.get('name') or stream.get('token') or 'inconnu'}")
        credentials = _rtsp_credentials_for_target(cl, rep, uri)
        desc = _rtsp_request(uri, "DESCRIBE", {"CSeq": "2"}, credentials=credentials)
        if desc.get("status") == 200:
            sdp_tracks.append(_sdp_summary(desc.get("body", "")))
        back_desc = _rtsp_request(uri, "DESCRIBE", {"CSeq": "3", "Require": "www.onvif.org/ver20/backchannel"},
                                  credentials=credentials)
        if back_desc.get("status") == 200:
            back_summary = _sdp_summary(back_desc.get("body", ""))
            if back_summary["backchannel_candidates"]:
                sdp_tracks.append(back_summary)
    audio_tracks = sum(x["audio_tracks"] for x in sdp_tracks)
    if src_count or audio_tracks:
        results.append(test_result("audio", "Audio entrant / microphone", "PARTIAL",
            f"Sources ONVIF={src_count}, pistes audio annoncées en SDP={audio_tracks}. Le flux RTP n'a pas été décodé ; le fonctionnement acoustique reste à confirmer."))
    elif any(e.get("operation") == "GetAudioSources" and e.get("status") == "unavailable" for e in evidence):
        results.append(test_result("audio", "Audio entrant / microphone", "PARTIAL", "Les appels ONVIF audio ne sont pas exploitables et aucune piste audio RTSP n'a été confirmée."))
    else:
        results.append(test_result("audio", "Audio entrant / microphone", "UNAVAILABLE", "Aucune source ni piste audio détectée."))
    if out_count:
        results.append(test_result("audio", "Sortie audio / haut-parleur", "ANNOUNCED",
            f"{out_count} sortie(s) audio déclarée(s). Aucun son n'a été envoyé ni acoustiquement vérifié."))
    else:
        results.append(test_result("audio", "Sortie audio / haut-parleur", "UNAVAILABLE",
            "Aucune sortie audio ONVIF exploitable détectée. Certaines implémentations exposent le retour audio uniquement dans le SDP RTSP."))
    backchannels = [b for summary in sdp_tracks for b in summary["backchannel_candidates"]]
    if backchannels:
        results.append(test_result("audio", "Négociation audio retour (backchannel)", "ANNOUNCED",
            "Le SDP contient des attributs compatibles avec un canal audio retour ; l'envoi RTP réel n'a pas été effectué.", backchannels))
    elif audio_tracks:
        results.append(test_result("audio", "Négociation audio retour (backchannel)", "PARTIAL",
            "Piste audio détectée, mais aucun attribut de backchannel explicite dans le SDP analysé."))
    else:
        results.append(test_result("audio", "Négociation audio retour (backchannel)", "UNAVAILABLE",
            "Aucun canal audio retour identifié dans les SDP accessibles."))
    if duplex:
        duplex_status = "PARTIAL" if (src_count or out_count or backchannels) else "UNAVAILABLE"
        results.append(test_result("audio", "Audio bidirectionnel simultané", duplex_status,
            "Sources, sorties et SDP analysés. Aucun PASS n'est attribué sans négociation SETUP, échange RTP simultané et validation acoustique du haut-parleur."))
    return results


def test_events_and_detection(cl, rep, window=0, detection=False):
    progress("Test événements : inventaire des topics et préparation de la souscription PullPoint")
    services = _service_map(rep)
    event_url = _find_service(services, "/ver10/events/wsdl")
    if not event_url:
        return [test_result("events", "Service événements ONVIF", "UNAVAILABLE", "Service Events non annoncé.")]
    progress("Événements : récupération des topics ONVIF")
    topics, error = _collect_event_topics(cl, event_url)
    results = []
    if error:
        results.append(test_result("events", "Inventaire des événements", "PARTIAL", error))
    else:
        categories = sorted({c for topic in topics for c in _category_for_detection(topic)})
        results.append(test_result("events", "Inventaire des événements", "PASS" if topics else "PARTIAL",
            f"{len(topics)} chemin(s) de topic exposé(s). Catégories repérées : {', '.join(categories) or 'aucune'}.",
            [{"topics": topics, "categories": categories}]))
    if detection:
        analytics_url = _find_service(services, "/ver20/analytics/wsdl")
        analytics_evidence = []
        if analytics_url:
            progress("Détection : interrogation des modules et règles Analytics")
            for op in ("GetSupportedAnalyticsModules", "GetSupportedRules"):
                progress(f"Détection : appel ONVIF {op}")
                data, err = _soap_test(cl, analytics_url, "tan", op)
                analytics_evidence.append({"operation": op, "data": data} if not err else {"operation": op, "error": err})
            # Les modules/règles configurés nécessitent les tokens de configuration découverts dans les profils.
            for svc_key in ("media1_profiles", "media2_profiles"):
                profiles = aslist(g(rep, "raw", svc_key, default=[]))
                for profile in profiles:
                    token = g(profile, "AnalyticsConfiguration", "@token") or g(profile, "Configurations", "Analytics", "@token")
                    if token:
                        for op in ("GetSupportedAnalyticsModules", "GetSupportedRules", "GetAnalyticsModules", "GetRules"):
                            prefix = f"<tan:ConfigurationToken>{escape(str(token))}</tan:ConfigurationToken>"
                            data, err = _soap_test(cl, analytics_url, "tan", op, prefix)
                            analytics_evidence.append({"operation": op, "token": token, "data": data} if not err else {"operation": op, "token": token, "error": err})
        analytics_text = json.dumps(analytics_evidence, ensure_ascii=False, default=str)
        topic_categories = {c for x in topics for c in _category_for_detection(x)} - {"vendor_specific"}
        analytics_categories = set(_category_for_detection(analytics_text)) - {"vendor_specific"}
        detected_categories = sorted(topic_categories | analytics_categories)
        results.append(test_result("detection", "Modules et règles analytiques", "PASS" if any(x.get("data") for x in analytics_evidence) else "PARTIAL" if analytics_url else "UNAVAILABLE",
            "Service Analytics interrogé. Les fonctions annoncées ne sont pas considérées opérationnelles sans événement observé.", analytics_evidence))
        progress(f"Détection : écoute PullPoint ({window}s) et classification des notifications")
        event_result = _event_subscription_test(cl, event_url, window, "Validation des événements de détection")
        results.append(event_result)
        observed_categories = {c for item in event_result.get("evidence", []) for c in item.get("categories", [])}
        for category in ("motion", "human", "animal", "vehicle", "face", "intrusion"):
            matching = [t for t in topics if category in _category_for_detection(t)]
            if category in detected_categories or matching:
                if category in observed_categories:
                    status, detail = "PASS", "Événement reçu pendant la fenêtre d'écoute et classé dans cette catégorie."
                else:
                    status, detail = "ANNOUNCED", "Fonction repérée dans les topics ou règles ; provoquer la scène correspondante pendant --detection-window pour la valider."
                results.append(test_result("detection", f"Détection {category}", status, detail, matching))
        if not detected_categories:
            results.append(test_result("detection", "Classification des détections", "PARTIAL",
                "Aucune catégorie standard reconnue ; les topics et règles constructeur restent consultables dans les preuves."))
    else:
        results.append(_event_subscription_test(cl, event_url, window, "Test de souscription aux événements"))
    return results


def _motion_context(cl, rep, topic_override):
    """URL du service Events et topics de mouvement à demander (None, [], erreur si indisponible)."""
    event_url = _find_service(_service_map(rep), "/ver10/events/wsdl")
    if not event_url:
        return None, [], "Service Events non annoncé."
    found, error = _collect_event_topics(cl, event_url)
    topics = list(topic_override) if topic_override else events.motion_topics(found)
    return event_url, topics, error


def _message_evidence(messages, limit=20):
    return [dict(m, motion=events.motion_state(m)) for m in messages[:limit]]


def _motion_results(info, topics, window, prefix):
    """Résultats communs PullPoint/push : abonnement, réception et mouvement observé."""
    messages = info["messages"]
    count = info.get("message_count", len(messages))
    results = []
    where = info.get("subscription_url") or info.get("callback_url") or "-"
    if not info["created"]:
        results.append(test_result("subscription", f"{prefix} : création de l'abonnement", "FAIL",
                                   "; ".join(info["errors"]) or "abonnement refusé", [info]))
        return results
    filter_note = ""
    if topics and not info["filtered"]:
        filter_note = " Le filtre de topics a été refusé par la caméra : écoute sans filtre."
    results.append(test_result("subscription", f"{prefix} : création de l'abonnement", "PASS",
                               f"Abonnement créé. Adresse d'abonnement : {where}.{filter_note}",
                               [{k: info.get(k) for k in ("event_url", "subscription_url", "callback_url",
                                                          "filter_topics", "filtered", "filter_fallback")}]))
    if messages:
        results.append(test_result("subscription", f"{prefix} : réception des notifications", "PASS",
                                   f"{count} notification(s) reçue(s) sur l'abonnement"
                                   + (f" (les {len(messages)} premières sont détaillées)." if count > len(messages) else "."),
                                   _message_evidence(messages), level="VALIDATED"))
    elif info.get("mode") == "push":
        hint = ("La caméra n'a pas contacté l'URL de rappel : vérifier le pare-feu de cette machine, le routage "
                "entre la caméra et cette machine, ou --callback-host/--callback-port (NAT, Docker).")
        if info.get("rejected"):
            hint = (f"{info['rejected']} requête(s) reçue(s) d'une autre adresse que la caméra ont été refusées ; "
                    "vérifier l'adresse utilisée par la caméra pour joindre cette machine.")
        results.append(test_result("subscription", f"{prefix} : réception des notifications", "FAIL",
                                   f"Aucune notification reçue en {window}s. {hint}"))
    else:
        detail = (f"Aucune notification reçue en {window}s. Beaucoup de caméras n'envoient rien tant qu'aucun "
                  "mouvement ne survient : bouger devant la caméra pendant l'écoute, puis recommencer.")
        if info["errors"]:
            detail = "Lecture impossible : " + info["errors"][0]
        results.append(test_result("subscription", f"{prefix} : réception des notifications",
                                   "FAIL" if info["errors"] else "MANUAL", detail))
    if info.get("mode") == "pullpoint":
        for key, label in (("sync", "demande d'état courant (SetSynchronizationPoint)"),
                           ("renew", "prolongation (Renew)")):
            if info.get(key) is not None:
                ok = info[key] == "ok"
                results.append(test_result("subscription", f"{prefix} : {label}", "PASS" if ok else "PARTIAL",
                                           "Opération acceptée." if ok else
                                           f"Non acceptée : {info[key]}. "
                                           + ("Facultatif : l'état courant est normalement envoyé à l'abonnement."
                                              if key == "sync" else
                                              "Sans Renew, recréer l'abonnement avant son expiration.")))
    if info.get("unsubscribe") is not None:
        ok = info["unsubscribe"] == "ok"
        results.append(test_result("subscription", f"{prefix} : fermeture (Unsubscribe)", "PASS" if ok else "PARTIAL",
                                   "Abonnement fermé." if ok else
                                   f"Non acceptée : {info['unsubscribe']}. L'abonnement expirera seul après 1 minute."))
    if info.get("motion_seen"):
        results.append(test_result("subscription", f"{prefix} : mouvement observé", "PASS",
                                   "Un mouvement (IsMotion=true) a été notifié pendant l'écoute.",
                                   [m for m in _message_evidence(messages) if m["motion"]], level="VALIDATED"))
    elif info.get("states_seen"):
        results.append(test_result("subscription", f"{prefix} : mouvement observé", "MANUAL",
                                   "L'état courant a été reçu (pas de mouvement). Bouger devant la caméra pendant "
                                   f"l'écoute (--detection-window, {window}s ici) pour valider le changement d'état."))
    else:
        results.append(test_result("subscription", f"{prefix} : mouvement observé", "MANUAL",
                                   "Aucun état de mouvement reçu : bouger devant la caméra pendant l'écoute."))
    return results


def test_motion_subscription(cl, rep, window=20, topic_override=None):
    """Valide l'abonnement PullPoint aux événements de mouvement. Retourne (résultats, guide)."""
    event_url, topics, error = _motion_context(cl, rep, topic_override)
    if not event_url:
        return [test_result("subscription", "Abonnement aux événements", "UNAVAILABLE", error)], []
    results = []
    if topics:
        results.append(test_result("subscription", "Topics de mouvement annoncés", "PASS",
                                   "Topic(s) trouvé(s) : " + ", ".join(topics), [{"topics": topics}]))
    else:
        results.append(test_result("subscription", "Topics de mouvement annoncés", "PARTIAL",
                                   (error + " " if error else "") + "Aucun topic contenant « Motion » : l'abonnement "
                                   "sera fait sans filtre. Lister les topics avec --test-events ; --event-topic "
                                   "permet d'en imposer un."))
    info = events.pullpoint_session(cl, event_url, topics, window)
    results.extend(_motion_results(info, topics, window, "PullPoint"))
    return results, events.build_guide(info, None, topics)


def test_push_subscription(cl, rep, window=20, topic_override=None, callback_host=None, callback_port=0):
    """Valide l'abonnement Subscribe avec URL de rappel locale. Retourne (résultats, guide)."""
    event_url, topics, error = _motion_context(cl, rep, topic_override)
    if not event_url:
        return [test_result("subscription", "Abonnement push", "UNAVAILABLE", error)], []
    info = events.push_session(cl, event_url, topics, window, callback_host, callback_port)
    return _motion_results(info, topics, window, "Push"), events.build_guide(None, info, topics)


def test_ptz(cl, rep, active=False):
    progress("Test PTZ : lecture des nœuds, configurations et presets (sans mouvement)")
    services = _service_map(rep)
    ptz_url = _find_service(services, "/ver20/ptz/wsdl")
    if not ptz_url:
        return [test_result("ptz", "Service PTZ", "UNAVAILABLE", "Service PTZ non annoncé.")]
    results = []
    progress("PTZ : appel GetNodes")
    nodes, err = _soap_test(cl, ptz_url, "tptz", "GetNodes")
    progress("PTZ : appel GetConfigurations")
    configs, err2 = _soap_test(cl, ptz_url, "tptz", "GetConfigurations")
    presets = []
    for stream in rep.get("streams", []):
        token = stream.get("token")
        if token:
            progress(f"PTZ : lecture des presets du profil {token}")
            data, e = _soap_test(cl, ptz_url, "tptz", "GetPresets", f"<tptz:ProfileToken>{escape(str(token))}</tptz:ProfileToken>")
            if not e:
                presets.extend(aslist(data.get("Preset")))
    if nodes:
        results.append(test_result("ptz", "Découverte des nœuds PTZ", "PASS", f"{len(aslist(nodes.get('PTZNode')))} nœud(s) exposé(s).", [nodes]))
    else:
        results.append(test_result("ptz", "Découverte des nœuds PTZ", "PARTIAL", err or "Aucun nœud retourné."))
    if configs:
        results.append(test_result("ptz", "Configurations PTZ", "PASS", f"{len(aslist(configs.get('PTZConfiguration')))} configuration(s).", [configs]))
    else:
        results.append(test_result("ptz", "Configurations PTZ", "PARTIAL", err2 or "Aucune configuration retournée."))
    results.append(test_result("ptz", "Positions prédéfinies", "PASS" if presets else "ANNOUNCED" if nodes else "UNAVAILABLE",
                               f"{len(presets)} preset(s) retourné(s)."))
    if active:
        if not getattr(cl, "allow_active_ptz", False):
            results.append(test_result("ptz", "Mouvement PTZ actif", "NOT_TESTED", "Confirmation explicite absente ; aucun déplacement envoyé."))
        elif not rep.get("streams"):
            results.append(test_result("ptz", "Mouvement PTZ actif", "NOT_TESTED", "Aucun profil utilisable."))
        else:
            token = next((x.get("token") for x in rep["streams"] if x.get("ptz") and x.get("token")), None)
            if not token:
                results.append(test_result("ptz", "Mouvement PTZ actif", "PARTIAL", "Aucun profil avec contrôle PTZ n'a été identifié."))
            else:
                move = (f"<tptz:ProfileToken>{escape(str(token))}</tptz:ProfileToken>"
                        '<tptz:Velocity><tt:PanTilt x="0.05" y="0"/><tt:Zoom x="0"/></tptz:Velocity>'
                        '<tptz:Timeout>PT0.5S</tptz:Timeout>')
                status_xml = f"<tptz:ProfileToken>{escape(str(token))}</tptz:ProfileToken>"
                progress("PTZ : lecture de la position initiale")
                before, before_error = _soap_test(cl, ptz_url, "tptz", "GetStatus", status_xml)
                progress("PTZ : envoi du bref mouvement autorisé")
                _, move_error = _soap_test(cl, ptz_url, "tptz", "ContinuousMove", move)
                time.sleep(0.6)
                progress("PTZ : arrêt du mouvement et vérification de la position")
                _, stop_error = _soap_test(cl, ptz_url, "tptz", "Stop",
                    f"<tptz:ProfileToken>{escape(str(token))}</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom>")
                after, after_error = _soap_test(cl, ptz_url, "tptz", "GetStatus", status_xml)
                before_xy = (tofloat(g(before, "PTZStatus", "Position", "PanTilt", "@x")),
                             tofloat(g(before, "PTZStatus", "Position", "PanTilt", "@y"))) if before else (None, None)
                after_xy = (tofloat(g(after, "PTZStatus", "Position", "PanTilt", "@x")),
                            tofloat(g(after, "PTZStatus", "Position", "PanTilt", "@y"))) if after else (None, None)
                moved = all(v is not None for v in before_xy + after_xy) and any(abs(a-b) > 1e-6 for a, b in zip(before_xy, after_xy))
                if not move_error and not stop_error and moved:
                    results.append(test_result("ptz", "Mouvement PTZ actif", "PASS", f"Déplacement confirmé par GetStatus : {before_xy} -> {after_xy} ; arrêt envoyé."))
                else:
                    results.append(test_result("ptz", "Mouvement PTZ actif", "PARTIAL",
                        f"Move={move_error or 'accepté'} ; Stop={stop_error or 'accepté'} ; déplacement observé={moved} ; GetStatus avant/après={before_error or after_error or 'disponible'}"))
    else:
        results.append(test_result("ptz", "Mouvement PTZ", "ANNOUNCED", "Aucun déplacement physique envoyé (mode non intrusif)."))
    return results


def test_imaging(cl, rep):
    progress("Test imagerie : lecture des réglages pour chaque source vidéo")
    results, evidence = [], []
    services = _service_map(rep)
    imaging_url = _find_service(services, "/ver20/imaging/wsdl")
    source_tokens = [x.get("token") for x in rep.get("video_sources", []) if x.get("token")]
    if imaging_url and source_tokens:
        for token in source_tokens:
            progress(f"Imagerie : GetImagingSettings pour la source {token}")
            data, err = _soap_test(cl, imaging_url, "timg", "GetImagingSettings",
                                   f"<timg:VideoSourceToken>{escape(str(token))}</timg:VideoSourceToken>")
            evidence.append({"token": token, "settings": data} if not err else {"token": token, "error": err})
        results.append(test_result("imaging", "Réglages d'image", "PASS" if any(x.get("settings") for x in evidence) else "PARTIAL",
                                   f"Interrogation de {len(source_tokens)} source(s) vidéo.", evidence))
    else:
        results.append(test_result("imaging", "Réglages d'image", "UNAVAILABLE", "Service Imaging ou source vidéo non annoncé."))
    return results


def test_network(cl, rep):
    progress("Test réseau : lecture de l’horloge, interfaces, DNS, NTP, protocoles et passerelle")
    results = []
    try:
        progress("Réseau : appel GetSystemDateAndTime")
        clock = cl.call(rep["device_url"], "tds", "GetSystemDateAndTime")
        results.append(test_result("network", "Horloge caméra", "PASS", "GetSystemDateAndTime répond.", [clock]))
    except OnvifError as exc:
        results.append(test_result("network", "Horloge caméra", "PARTIAL", str(exc)))
    interface_data = None
    for op, label in (("GetNetworkProtocols", "Protocoles réseau"),
                      ("GetNetworkInterfaces", "Interfaces réseau"),
                      ("GetDNS", "DNS"), ("GetNTP", "NTP"),
                      ("GetNetworkDefaultGateway", "Passerelle")):
        try:
            progress(f"Réseau : appel {op}")
            data = cl.call(rep["device_url"], "tds", op)
            if op == "GetNetworkInterfaces":
                interface_data = data
            results.append(test_result("network", label, "PASS", f"{op} répond.", [data]))
        except OnvifError as exc:
            results.append(test_result("network", label, "PARTIAL", str(exc)))
    if interface_data is not None:
        addresses = []
        def walk(node, interface="?"):
            if isinstance(node, dict):
                name = txt(node.get("Info", {}).get("Name")) if isinstance(node.get("Info"), dict) else None
                current = name or interface
                for key, value in node.items():
                    if key.lower() in ("ipv4address", "address") and isinstance(value, (str, int)):
                        try:
                            ip = str(ipaddress.IPv4Address(str(value)))
                            addresses.append((ip, current))
                        except ipaddress.AddressValueError:
                            pass
                    else:
                        walk(value, current)
            elif isinstance(node, list):
                for item in node:
                    walk(item, interface)
        walk(interface_data)
        by_ip = {}
        for ip, interface in addresses:
            by_ip.setdefault(ip, set()).add(interface)
        duplicates = {ip: sorted(names) for ip, names in by_ip.items() if len(names) > 1}
        if duplicates:
            results.append(test_result("network", "Adresses IPv4 dupliquées", "PARTIAL",
                "Plusieurs interfaces ONVIF déclarent la même adresse IPv4 ; vérifier le câblage, le DHCP et la configuration avant toute modification.",
                [{"duplicates": duplicates}]))
    return results


def run_capability_tests(cl, rep, args):
    """Exécute uniquement les sondes compatibles avec les services découverts."""
    tests = []
    all_tests = bool(args.test_all or args.capability_test)
    progress("Début de la campagne de tests fonctionnels ONVIF")
    if all_tests or args.test_video:
        tests.extend(test_video(cl, rep))
    if all_tests or args.test_audio or args.test_audio_duplex:
        tests.extend(test_audio(cl, rep, duplex=bool(args.test_audio_duplex), window=args.detection_window))
    if all_tests or args.test_events or args.test_detection:
        tests.extend(test_events_and_detection(cl, rep, window=args.detection_window,
                                               detection=bool(args.test_detection or all_tests)))
    guide = []
    sub_window = args.detection_window or 20
    topic_override = getattr(args, "event_topic", None) or None
    if getattr(args, "test_motion", False):
        results, lines = test_motion_subscription(cl, rep, sub_window, topic_override)
        tests.extend(results)
        guide.extend(lines)
    if getattr(args, "test_push", False):
        results, lines = test_push_subscription(cl, rep, sub_window, topic_override,
                                                getattr(args, "callback_host", None),
                                                getattr(args, "callback_port", 0) or 0)
        tests.extend(results)
        guide.extend(line for line in lines if line not in guide)
    if all_tests or args.test_ptz:
        tests.extend(test_ptz(cl, rep, active=args.test_ptz_active))
    if all_tests or args.test_imaging:
        tests.extend(test_imaging(cl, rep))
    if all_tests or args.test_network:
        tests.extend(test_network(cl, rep))
    progress(f"Campagne terminée : {len(tests)} résultat(s) de test calculé(s)")
    counts = {status: sum(1 for t in tests if t["status"] == status) for status in TEST_STATUS}
    levels = {level: sum(1 for t in tests if t.get("level") == level)
              for level in ("DECLARED", "ACCESSIBLE", "VALIDATED", "INCONCLUSIVE")}
    return {"version": __version__, "target": rep.get("target"), "generated_at": dt.datetime.now(UTC).isoformat(),
            "method": "ONVIF standard + sondes RTSP ; aucun changement persistant",
            "summary": counts, "evidence_levels": levels, "tests": tests, "subscription_guide": guide,
            "limitations": [
                "Une capacité annoncée n'est pas une capacité opérationnelle.",
                "Les tests RTSP utilisent Basic/Digest seulement si l'hôte RTSP correspond exactement à la caméra ciblée ; Basic sur RTSP non chiffré expose les identifiants sur le réseau local.",
                "La présence d'une piste audio ne prouve pas le fonctionnement acoustique du microphone ; ce moteur vérifie l'annonce SDP, pas encore le décodage RTP prolongé.",
                "La négociation de backchannel ne prouve pas l'émission audio RTP ni le fonctionnement du haut-parleur.",
                "Un abonnement aux événements prouve que la caméra notifie ; la qualité de sa détection de mouvement (réglage de sensibilité, zones) n'est pas évaluée.",
                "Les détections humain/animal/véhicule nécessitent une scène de test réelle pendant la fenêtre d'écoute.",
                "Aucun son de test ni changement de configuration n'est envoyé ; le mouvement PTZ est possible uniquement avec --test-ptz-active et confirmation explicite.",
                "La transmission audio sortante et le full-duplex RTP ne sont pas encore exercés : le moteur détecte les sorties et négocie/inspecte les indices SDP de backchannel, sans émettre de son.",
            ]}


def render_test_report(report):
    lines = [f"=== Tests de capacités ONVIF — {report.get('target')} ===",
             f"Version moteur : {report.get('version')}", "", "Synthèse :"]
    for status, label in TEST_STATUS.items():
        count = report.get("summary", {}).get(status, 0)
        if count:
            lines.append(f"  {label:<18} {count}")
    if report.get("evidence_levels"):
        lines.append("Niveaux de preuve : " + ", ".join(
            f"{label}={report['evidence_levels'].get(key, 0)}" for key, label in
            (("DECLARED", "déclaré"), ("ACCESSIBLE", "accessible"),
             ("VALIDATED", "validé"), ("INCONCLUSIVE", "non établi"))))
    for test in report.get("tests", []):
        lines += ["", f"[{test['status_label']} / {test.get('level_label', 'NON ÉTABLI')}] {test['family']} — {test['name']}"]
        if test.get("detail"):
            lines.append("  " + test["detail"])
        for ev in test.get("evidence", [])[:4]:
            rendered = json.dumps(ev, ensure_ascii=False, default=str)
            lines.append("  Preuve : " + (rendered[:900] + ("…" if len(rendered) > 900 else "")))
    if report.get("subscription_guide"):
        lines += ["", "Comment s'abonner aux événements de cette caméra :"]
        lines += ["  " + x if not x.startswith("  ") else x for x in report["subscription_guide"]]
    lines += ["", "Limites :"] + ["  - " + x for x in report.get("limitations", [])]
    return "\n".join(lines)



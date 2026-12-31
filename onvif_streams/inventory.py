from __future__ import annotations

import re
import urllib.parse
from xml.sax.saxutils import escape

from . import common
from .common import (
    MEDIA1_NS,
    MEDIA2_NS,
    OnvifError,
    OnvifHttpNotFoundError,
    REPAIRED,
    aslist,
    clean_uri,
    g,
    mask_secrets,
    posfloat,
    rehost,
    tofloat,
    toint,
    txt,
)

# --------------------------------------------------------------------------
# Collecte
# --------------------------------------------------------------------------
def safe(errors, label, fn, default=None):
    try:
        return fn()
    except OnvifHttpNotFoundError:
        # Un 404 indique généralement un port ONVIF ou un chemin d'endpoint erroné.
        # Ne pas le convertir en simple erreur locale : toute la campagne doit s'arrêter.
        raise
    except OnvifError as e:
        msg = str(e)
        errors.append(msg if msg.startswith(label.split("(")[0]) else f"{label} : {msg}")
        return default


def normalize_media1(p, uri, snap):
    v = p.get("VideoEncoderConfiguration") or {}
    rc = v.get("RateControl") or {}
    res = v.get("Resolution") or {}
    codec_blk = v.get("H264") or v.get("H265") or v.get("MPEG4") or {}
    a = p.get("AudioEncoderConfiguration") or {}
    return {
        "api": "media1",
        "token": p.get("@token"),
        "name": txt(p.get("Name")),
        "video": {
            "codec": txt(v.get("Encoding")),
            "width": toint(res.get("Width")), "height": toint(res.get("Height")),
            "fps": posfloat(rc.get("FrameRateLimit")),
            "bitrate_kbps": toint(rc.get("BitrateLimit")),
            "gop": toint(codec_blk.get("GovLength")),
            "profile": txt(codec_blk.get("H264Profile") or codec_blk.get("Mpeg4Profile")),
            "quality": tofloat(v.get("Quality")),
        } if v else None,
        "audio": {
            "codec": txt(a.get("Encoding")), "bitrate_kbps": toint(a.get("Bitrate")),
            "samplerate_khz": tofloat(a.get("SampleRate")),
        } if a else None,
        "ptz": bool(p.get("PTZConfiguration")),
        "metadata": bool(p.get("MetadataConfiguration")),
        "analytics": bool(p.get("VideoAnalyticsConfiguration")),
        **uri, **snap,
    }


def normalize_media2(p, uri, snap):
    c = p.get("Configurations") or {}
    v = c.get("VideoEncoder") or {}
    rc = v.get("RateControl") or {}
    res = v.get("Resolution") or {}
    a = c.get("AudioEncoder") or {}
    return {
        "api": "media2",
        "token": p.get("@token"),
        "name": txt(p.get("Name")),
        "video": {
            "codec": txt(v.get("Encoding")),
            "width": toint(res.get("Width")), "height": toint(res.get("Height")),
            "fps": posfloat(rc.get("FrameRateLimit")),
            "bitrate_kbps": toint(rc.get("BitRateLimit") or rc.get("BitrateLimit")),
            # Media2 : GovLength et Profile sont des attributs de VideoEncoder (éléments chez certains)
            "gop": toint(v.get("@GovLength") or v.get("GovLength")),
            "profile": txt(v.get("@Profile") or v.get("Profile")),
            "quality": tofloat(v.get("Quality")),
        } if v else None,
        "audio": {
            "codec": txt(a.get("Encoding")), "bitrate_kbps": toint(a.get("Bitrate")),
            "samplerate_khz": tofloat(a.get("SampleRate")),
        } if a else None,
        "ptz": bool(c.get("PTZ")),
        "metadata": bool(c.get("Metadata")),
        "analytics": bool(c.get("Analytics")),
        **uri, **snap,
    }


def protect_uri(uri, cl, notes):
    """Détecte des identifiants intégrés au chemin/à la requête de l'URI RTSP (ex. user=..._password=...).
    Retourne rtsp_uri (masqué sauf --show-secrets) et rtsp_template (placeholders Frigate, sans secret)."""
    tpl = uri
    if cl.password and len(cl.password) >= 3:
        tpl = tpl.replace(cl.password, "{FRIGATE_RTSP_PASSWORD}")
    else:
        tpl = re.sub(r"(?i)(pass(?:word|wd)?=)[^_&?/\s]+", r"\1{FRIGATE_RTSP_PASSWORD}", tpl)
    if cl.user:
        tpl = tpl.replace(f"user={cl.user}", "user={FRIGATE_RTSP_USER}").replace(
            f"username={cl.user}", "username={FRIGATE_RTSP_USER}")
    else:
        tpl = re.sub(r"(?i)(user(?:name)?=)[^_&?/\s]+", r"\1{FRIGATE_RTSP_USER}", tpl)
    has = tpl != uri
    shown = uri
    if has:
        notes.append("identifiants intégrés dans le chemin de l'URI RTSP (masqués ; --show-secrets pour les voir)")
        if not common.SHOW_SECRETS:
            shown = tpl.replace("{FRIGATE_RTSP_PASSWORD}", "***").replace("{FRIGATE_RTSP_USER}", cl.user or "***")
    return {"rtsp_uri": shown, "rtsp_template": tpl, "rtsp_creds_in_uri": has,
            # Conservée uniquement en mémoire pour les sondes RTSP ; retirée avant tout rendu.
            "rtsp_uri_raw": uri}


def get_uri_media1(cl, url, tok, host, force_host, errors):
    last = None
    for proto in ("RTSP", "UDP", "TCP"):
        inner = (
            "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>"
            f"<tt:Transport><tt:Protocol>{proto}</tt:Protocol></tt:Transport></trt:StreamSetup>"
            f"<trt:ProfileToken>{escape(tok)}</trt:ProfileToken>"
        )
        try:
            r = cl.call(url, "trt", "GetStreamUri", inner)
        except OnvifError as e:
            last = e
            continue
        mu = r.get("MediaUri") or {}
        raw = txt(mu.get("Uri"))
        if raw:
            uri, notes = clean_uri(raw, host, force_host)
            prot = protect_uri(uri, cl, notes)
            return {
                **prot, "rtsp_notes": notes, "transport_requested": proto,
                "uri_invalid_after_connect": txt(mu.get("InvalidAfterConnect")),
                "uri_invalid_after_reboot": txt(mu.get("InvalidAfterReboot")),
                "uri_timeout": txt(mu.get("Timeout")),
            }
    errors.append(f"GetStreamUri(media1,{tok}) : {last}")
    return {"rtsp_uri": None, "rtsp_template": None, "rtsp_notes": []}


def get_uri_media2(cl, url, tok, host, force_host, errors):
    last = None
    for proto in ("RTSP", "RtspUnicast"):
        inner = (
            f"<tr2:Protocol>{proto}</tr2:Protocol>"
            f"<tr2:ProfileToken>{escape(tok)}</tr2:ProfileToken>"
        )
        try:
            r = cl.call(url, "tr2", "GetStreamUri", inner)
        except OnvifError as e:
            last = e
            continue
        raw = txt(r.get("Uri"))
        if raw:
            uri, notes = clean_uri(raw, host, force_host)
            prot = protect_uri(uri, cl, notes)
            return {**prot, "rtsp_notes": notes, "transport_requested": proto}
    errors.append(f"GetStreamUri(media2,{tok}) : {last}")
    return {"rtsp_uri": None, "rtsp_template": None, "rtsp_notes": []}


def get_snapshot(cl, url, svc, tok, host, force_host, errors):
    inner = f"<{svc}:ProfileToken>{escape(tok)}</{svc}:ProfileToken>"
    try:
        r = cl.call(url, svc, "GetSnapshotUri", inner)
    except OnvifError as e:
        errors.append(f"GetSnapshotUri({svc},{tok}) : {e}")
        return {"snapshot_uri": None}
    raw = txt(g(r, "MediaUri", "Uri")) if svc == "trt" else txt(r.get("Uri"))
    if not raw:
        return {"snapshot_uri": None}
    uri, _ = clean_uri(raw, host, force_host)
    if common.SHOW_SECRETS:
        return {"snapshot_uri": uri, "snapshot_has_credentials": False}
    masked = mask_secrets(uri)
    return {"snapshot_uri": masked, "snapshot_has_credentials": masked != uri}


def collect(args, cl, host, device_url):
    rep = {"target": host, "device_url": device_url, "errors": [], "notes": [], "raw": {}}
    err = rep["errors"]

    common.progress(f"Connexion à {host} et synchronisation de l’horloge caméra")
    rep["time"] = safe(err, "heure", lambda: cl.sync_time(device_url))
    if rep["time"] and abs(rep["time"]["offset_seconds"]) > 5:
        rep["notes"].append(
            f"Horloge caméra décalée de {rep['time']['offset_seconds']} s : compensé dans WS-Security, "
            "mais pensez à configurer le NTP de la caméra."
            + (" Un écart proche d'une heure suggère un fuseau ou l'heure d'été mal appliqués côté caméra."
               if abs(abs(rep["time"]["offset_seconds"]) - 3600) < 120 else "")
        )

    common.progress("Lecture de l’identification et du firmware (GetDeviceInformation)")
    rep["device"] = safe(err, "GetDeviceInformation",
                         lambda: cl.call(device_url, "tds", "GetDeviceInformation"), {})

    common.progress("Lecture des scopes et profils ONVIF")
    scopes = safe(err, "GetScopes", lambda: cl.call(device_url, "tds", "GetScopes"), {})
    items = [txt(s.get("ScopeItem")) if isinstance(s, dict) else s for s in aslist(scopes.get("Scopes"))]
    rep["scopes"] = items
    rep["onvif_profiles"] = sorted({i.rsplit("/", 1)[-1] for i in items if i and "/Profile/" in i})

    common.progress("Lecture des protocoles réseau annoncés")
    protos = safe(err, "GetNetworkProtocols",
                  lambda: cl.call(device_url, "tds", "GetNetworkProtocols"), {})
    rep["network_protocols"] = [
        {"name": txt(p.get("Name")), "enabled": txt(p.get("Enabled")),
         "ports": [txt(x) for x in aslist(p.get("Port"))]}
        for p in aslist(protos.get("NetworkProtocols")) if isinstance(p, dict)
    ]

    # --- découverte des services (XAddr Media / Media2) ---
    services = {}
    common.progress("Découverte des services ONVIF (GetServices)")
    r = safe(err, "GetServices", lambda: cl.call(
        device_url, "tds", "GetServices", "<tds:IncludeCapability>false</tds:IncludeCapability>"), {})
    for s in aslist(r.get("Service")):
        if isinstance(s, dict) and txt(s.get("Namespace")) and txt(s.get("XAddr")):
            services[txt(s["Namespace"])] = {
                "xaddr": rehost(txt(s["XAddr"]), host),
                "version": f"{g(s,'Version','Major')}.{g(s,'Version','Minor')}",
                "announced_xaddr": txt(s["XAddr"]),
            }
    if MEDIA1_NS not in services:  # repli : GetCapabilities
        caps = safe(err, "GetCapabilities", lambda: cl.call(
            device_url, "tds", "GetCapabilities", "<tds:Category>All</tds:Category>"), {})
        xa = txt(g(caps, "Capabilities", "Media", "XAddr"))
        if xa:
            services[MEDIA1_NS] = {"xaddr": rehost(xa, host), "version": "?"}
    rep["services"] = services
    odd = {urllib.parse.urlsplit(v["announced_xaddr"]).hostname
           for v in services.values() if v.get("announced_xaddr")} - {None, host}
    if odd:
        rep["notes"].append(
            f"La caméra annonce ses services en {', '.join(sorted(odd))} (≠ {host}) : adresse remplacée par {host}. "
            "Sa configuration réseau ONVIF semble obsolète ou erronée.")

    streams = []
    if MEDIA1_NS in services:
        common.progress("Inventaire Media1 : sources vidéo, profils, URI RTSP et snapshots")
        url = services[MEDIA1_NS]["xaddr"]
        rep["video_sources"] = [
            {"token": vs.get("@token"), "framerate": txt(vs.get("Framerate")),
             "width": toint(g(vs, "Resolution", "Width")), "height": toint(g(vs, "Resolution", "Height"))}
            for vs in aslist(safe(err, "GetVideoSources",
                                  lambda: cl.call(url, "trt", "GetVideoSources"), {}).get("VideoSources"))
            if isinstance(vs, dict)
        ]
        profs = [p for p in aslist(safe(err, "GetProfiles(media1)",
                                        lambda: cl.call(url, "trt", "GetProfiles"), {}).get("Profiles"))
                 if isinstance(p, dict)]
        rep["raw"]["media1_profiles"] = profs
        for index, p in enumerate(profs, 1):
            tok = p.get("@token")
            common.progress(f"Media1 : récupération des URI du profil {index}/{len(profs)} ({tok or 'sans token'})")
            uri = get_uri_media1(cl, url, tok, host, args.force_host, err)
            snap = get_snapshot(cl, url, "trt", tok, host, args.force_host, err)
            streams.append(normalize_media1(p, uri, snap))
        if args.options:
            opts = {}
            for t in {g(p, "VideoEncoderConfiguration", "@token") for p in profs} - {None}:
                opts[t] = safe(err, f"GetVideoEncoderConfigurationOptions(media1,{t})", lambda t=t: cl.call(
                    url, "trt", "GetVideoEncoderConfigurationOptions",
                    f"<trt:ConfigurationToken>{escape(t)}</trt:ConfigurationToken>"))
            rep["raw"]["media1_video_encoder_options"] = opts

    if MEDIA2_NS in services:
        common.progress("Inventaire Media2 : profils, URI RTSP et snapshots")
        url = services[MEDIA2_NS]["xaddr"]
        profs = [p for p in aslist(safe(err, "GetProfiles(media2)", lambda: cl.call(
            url, "tr2", "GetProfiles", "<tr2:Type>All</tr2:Type>"), {}).get("Profiles")) if isinstance(p, dict)]
        rep["raw"]["media2_profiles"] = profs
        for index, p in enumerate(profs, 1):
            tok = p.get("@token")
            common.progress(f"Media2 : récupération des URI du profil {index}/{len(profs)} ({tok or 'sans token'})")
            uri = get_uri_media2(cl, url, tok, host, args.force_host, err)
            snap = get_snapshot(cl, url, "tr2", tok, host, args.force_host, err)
            streams.append(normalize_media2(p, uri, snap))
        if args.options:
            opts = {}
            for t in {g(p, "Configurations", "VideoEncoder", "@token") for p in profs} - {None}:
                opts[t] = safe(err, f"GetVideoEncoderConfigurationOptions(media2,{t})", lambda t=t: cl.call(
                    url, "tr2", "GetVideoEncoderConfigurationOptions",
                    f"<tr2:ConfigurationToken>{escape(t)}</tr2:ConfigurationToken>"))
            rep["raw"]["media2_video_encoder_options"] = opts

    if not services:
        err.append("Aucun service Media trouvé (ONVIF désactivé ? mauvais port ? identifiants ?)")
    if MEDIA2_NS not in services and any(
            (s["video"] or {}).get("codec", "") in ("H265", "HEVC") for s in streams):
        rep["notes"].append("H.265 annoncé via Media1 : comportement variable selon les marques.")
    if REPAIRED[0]:
        rep["notes"].append(
            f"La caméra a renvoyé {REPAIRED[0]} réponse(s) en XML invalide ('&' non échappés dans les URI) : "
            "réparées automatiquement.")
    if not cl.user and any(not s["rtsp_uri"] for s in streams):
        rep["notes"].append(
            "GetStreamUri a échoué sans authentification : relancer avec -u (mot de passe demandé), "
            "et --debug si cela persiste.")
    if any(s.get("snapshot_has_credentials") for s in streams):
        rep["notes"].append(
            "L'URI de snapshot contient des identifiants en clair (masqués ici ; --show-secrets pour les voir)"
            + ("" if cl.user else " ; la caméra les a fournis à une requête non authentifiée") + ".")
    common.progress(f"Inventaire terminé : {len(streams)} profil(s)/flux candidat(s) collecté(s)")
    rep["streams"] = streams
    rep["auth_mode"] = cl.mode
    return rep



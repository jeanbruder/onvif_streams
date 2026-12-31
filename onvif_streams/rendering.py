from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse

from .common import DETAIL_MSG, txt
from .discovery import scan_lan

# --------------------------------------------------------------------------
# Rendus
# --------------------------------------------------------------------------
def render_text(rep):
    L = []
    d = rep["device"] or {}
    L.append(f"=== Caméra {rep['target']} ===")
    for k, label in (("Manufacturer", "Fabricant"), ("Model", "Modèle"),
                     ("FirmwareVersion", "Firmware"), ("SerialNumber", "N° série"),
                     ("HardwareId", "HardwareId")):
        if d.get(k):
            L.append(f"{label:<12}: {txt(d[k])}")
    if rep.get("onvif_profiles"):
        L.append(f"Profils ONVIF: {', '.join(rep['onvif_profiles'])}")
    t = rep.get("time")
    if t:
        L.append(f"Horloge     : {t['type']} / TZ {t['timezone']} / écart {t['offset_seconds']} s")
    L.append(f"Auth        : {rep['auth_mode']}")
    for p in rep.get("network_protocols", []):
        L.append(f"Protocole   : {p['name']} activé={p['enabled']} ports={','.join(p['ports'])}")
    L.append("Services    :")
    for ns, s in rep["services"].items():
        L.append(f"  - {ns} v{s['version']} -> {s['xaddr']}")
    if rep.get("video_sources"):
        L.append("Sources vidéo :")
        for vs in rep["video_sources"]:
            L.append(f"  - {vs['token']} : {vs['width']}x{vs['height']} @ {vs['framerate']} fps")
    L.append("")
    L.append(f"=== Flux ({len(rep['streams'])}) ===")
    for s in rep["streams"]:
        L.append(f"[{s['api']}] profil '{s['name']}' (token={s['token']})")
        v = s["video"]
        if v:
            L.append(
                f"    vidéo : {v['codec']} {v['width']}x{v['height']} @ {v['fps'] or '?'} fps, "
                f"{v['bitrate_kbps']} kbps, GOP {v['gop']}, profil {v['profile']}")
        else:
            L.append("    vidéo : (aucun encodeur vidéo dans ce profil)")
        a = s["audio"]
        if a:
            L.append(f"    audio : {a['codec']} {a['bitrate_kbps']} kbps @ {a['samplerate_khz']} kHz")
        L.append(f"    RTSP  : {s['rtsp_uri']}")
        for n in s.get("rtsp_notes", []):
            L.append(f"            ! {n}")
        L.append(f"    snap  : {s['snapshot_uri']}")
        L.append(f"    PTZ={'oui' if s['ptz'] else 'non'}  metadata={'oui' if s['metadata'] else 'non'}"
                 f"  analytics={'oui' if s['analytics'] else 'non'}")
    if rep["notes"]:
        L += ["", "Remarques :"] + [f"  * {n}" for n in rep["notes"]]
    if rep["errors"]:
        L += ["", "Erreurs / appels non supportés :"] + [f"  - {e}" for e in rep["errors"]]
    return "\n".join(L)


def frigate_parts(rep, user, name, password=None, show_secrets=False):
    """Fragments YAML Frigate d'une caméra, ou None si aucun flux H.264/H.265 exploitable."""
    uniq = {}
    for s in rep["streams"]:
        v = s["video"]
        if not v or not s["rtsp_uri"] or (v["codec"] or "").upper() in ("JPEG", "MJPEG"):
            continue
        if s["token"] not in uniq or s["api"] == "media2":
            uniq[s["token"]] = s
    vids = sorted(uniq.values(), key=lambda s: (s["video"]["width"] or 0) * (s["video"]["height"] or 0),
                  reverse=True)
    if not vids:
        return None

    # --show-secrets : identifiant et mot de passe réels, encodés en URL (percent-encoding, aucun
    # caractère réservé conservé), à la place des placeholders {FRIGATE_RTSP_*}.
    real = bool(show_secrets and user and password is not None)

    def fill(uri):
        if not real:
            return uri
        return (uri.replace("{FRIGATE_RTSP_USER}", urllib.parse.quote(user, safe=""))
                   .replace("{FRIGATE_RTSP_PASSWORD}", urllib.parse.quote(password, safe="")))

    def with_creds(s):
        uri = s.get("rtsp_template") or s["rtsp_uri"]
        if s.get("rtsp_creds_in_uri") or not user:
            return fill(uri)  # identifiants déjà dans le chemin (placeholders) ou pas d'identifiants
        p = urllib.parse.urlsplit(uri)
        return fill(urllib.parse.urlunsplit(
            (p.scheme, "{FRIGATE_RTSP_USER}:{FRIGATE_RTSP_PASSWORD}@" + p.netloc, p.path, p.query, p.fragment)))

    main = vids[0]
    sub = vids[-1] if len(vids) > 1 else None
    # JSON strings are valid YAML double-quoted scalars and correctly escape \", \\,
    # tabulations et caractères de contrôle issus d'une URI ou d'un nom fourni.
    def yaml_scalar(value):
        return json.dumps(str(value), ensure_ascii=False)

    def comment_text(value):
        return re.sub(r"[\r\n\x00-\x1f]+", " ", str(value or " ")).strip()

    # Les expressions sont calculées avant les f-strings : les guillemets imbriqués ne sont
    # valides qu'à partir de Python 3.12 (PEP 701), alors que le programme vise Python 3.8+.
    restream = "rtsp://127.0.0.1:8554/" + name
    path_main, path_sub = yaml_scalar(restream + "_main"), yaml_scalar(restream + "_sub")
    streams = [f"    {yaml_scalar(name + '_main')}:", f"      - {yaml_scalar(with_creds(main))}"]
    if sub:
        streams += [f"    {yaml_scalar(name + '_sub')}:", f"      - {yaml_scalar(with_creds(sub))}"]
    mv = main["video"]
    cam = [f"  {yaml_scalar(name)}:", "    ffmpeg:", "      inputs:"]
    if sub:
        cam += [f"        - path: {path_main}",
                "          input_args: preset-rtsp-restream", "          roles: [record]",
                f"        - path: {path_sub}",
                "          input_args: preset-rtsp-restream", "          roles: [detect]"]
        dv = sub["video"]
    else:
        cam += [f"        - path: {path_main}",
                "          input_args: preset-rtsp-restream", "          roles: [detect, record]"]
        dv = mv
    cam += ["    detect:", f"      width: {dv['width']}", f"      height: {dv['height']}",
            f"      fps: 5   # recommandation Frigate ; flux caméra : {dv['fps']} fps"]
    comments = [f"# main : {comment_text(main['api'])} '{comment_text(main['name'])}' "
                f"{comment_text(mv['codec'])} {mv['width']}x{mv['height']} @ {mv['fps']} fps"]
    if sub:
        sv = sub["video"]
        comments.append(f"# sub  : {comment_text(sub['api'])} '{comment_text(sub['name'])}' "
                        f"{comment_text(sv['codec'])} {sv['width']}x{sv['height']} @ {sv['fps']} fps")
    if (mv["codec"] or "").upper() in ("H265", "HEVC"):
        comments.append("# Flux principal H.265 : vérifier le support de l'affichage live côté navigateur (go2rtc/WebRTC).")
    return {"streams": streams, "camera": cam, "comments": comments, "real": real,
            "creds_in_path": any(s.get("rtsp_creds_in_uri") for s in (main, sub) if s)}


def frigate_header(real, creds_in_path):
    if real:
        hdr = ["# ATTENTION : identifiants en clair (encodés en URL) dans ce fichier : droits restreints, ne pas versionner."]
        if creds_in_path:
            hdr.append("# Identifiants dans le chemin de l'URI (format propre à cette caméra) : elle doit décoder les %XX ;")
            hdr.append("# en cas d'échec d'authentification, utiliser un mot de passe alphanumérique et valider avec ffprobe.")
        return hdr
    return ["# À adapter. Définir FRIGATE_RTSP_USER / FRIGATE_RTSP_PASSWORD dans l'environnement du conteneur.",
            "# Si le mot de passe contient des caractères spéciaux (@ : / # ?), il doit être encodé en URL."]


def frigate_yaml(rep, user, name, password=None, show_secrets=False):
    p = frigate_parts(rep, user, name, password, show_secrets)
    if not p:
        return "# Aucun flux vidéo H.264/H.265 exploitable trouvé."
    out = frigate_header(p["real"], p["creds_in_path"]) + ["go2rtc:", "  streams:"] + p["streams"]
    out += ["", "cameras:"] + p["camera"] + [""] + p["comments"]
    return "\n".join(out)


# --------------------------------------------------------------------------
# Rendus du scan
# --------------------------------------------------------------------------
def device_model(d):
    rep = d.get("details") or {}
    info = rep.get("device") or {}
    m = " ".join(filter(None, [txt(info.get("Manufacturer")), txt(info.get("Model"))]))
    return m or (d.get("wsd") or {}).get("hardware") or "-"


def streams_summary(rep):
    if not rep:
        return "-"
    uniq = {}
    for s in rep.get("streams", []):
        if s.get("video") and (s["token"] not in uniq or s["api"] == "media2"):
            uniq[s["token"]] = s
    items = sorted(uniq.values(), key=lambda s: -((s["video"]["width"] or 0) * (s["video"]["height"] or 0)))
    parts = []
    for s in items:
        v = s["video"]
        parts.append(f"{v['codec'] or '?'} {v['width']}x{v['height']}" + (f"@{v['fps']:g}" if v.get("fps") else ""))
    return " + ".join(parts) or "-"




def render_scan_text(res):
    sc, devs = res["scan"], res["devices"]
    L = [f"=== {len(devs)} équipement(s) vidéo détecté(s) — {sc['hosts_scanned']} hôte(s) ciblé(s), "
         f"{sc['alive_hosts']} joignable(s) en TCP, {sc['duration_s']} s ({', '.join(sc['networks'])}) ==="]
    if not devs:
        L.append("Aucune caméra trouvée. Vérifier : réseau/VLAN ciblé, pare-feu, ONVIF activé sur la caméra, "
                 "port ONVIF non standard (--scan-ports).")
    else:
        rows = [("IP", "MAC (fabricant)", "Détection", "Modèle", "Flux")]
        for d in devs:
            mac = d.get("mac") or "-"
            if d.get("vendor"):
                mac += f" ({d['vendor']})"
            port = (d.get("onvif") or {}).get("port") or (d.get("rtsp") or {}).get("port")
            rows.append((d["ip"], mac, d["kind"] + (f" :{port}" if port else ""), device_model(d),
                         streams_summary(d.get("details"))))
        w = [max(len(r[i]) for r in rows) for i in range(4)]
        for r in rows:
            L.append("  ".join(r[i].ljust(w[i]) for i in range(4)) + "  " + r[4])
    for d in devs:
        L += ["", "-" * 72, f"[{d['ip']}] {d['kind']}"]
        o = d.get("onvif")
        if o:
            L.append(f"  Service ONVIF : {o['url']}" + ("" if o["kind"] == "confirmed" else "  (réponse partielle)"))
        L.append(f"  Ports ouverts : {', '.join(map(str, d.get('open_ports', []))) or '-'}")
        L.append(f"  Détecté via   : {', '.join(d.get('sources', [])) or '-'}")
        w_ = d.get("wsd")
        if w_:
            L.append(f"  WS-Discovery  : nom={w_['name'] or '-'}, matériel={w_['hardware'] or '-'}, "
                     f"profils={','.join(w_['profiles']) or '-'}, types={' '.join(w_['types']) or '-'}")
        r = d.get("rtsp")
        if r:
            L.append(f"  RTSP          : rtsp://{d['ip']}:{r['port']} {r['status']}"
                     + (f" — Server: {r['server']}" if r.get("server") else "")
                     + (f" — Public: {r['public']}" if r.get("public") else ""))
        h = d.get("http")
        if h:
            L.append(f"  Web           : {h['scheme']}://{d['ip']}:{h['port']}"
                     + (f" Server={h['server']}" if h.get("server") else "")
                     + (f" titre=\"{h['title']}\"" if h.get("title") else "")
                     + (f" realm=\"{h['realm']}\"" if h.get("realm") else ""))
        if d.get("error"):
            L.append(f"  Erreur        : {d['error']}")
        st = d.get("detail_status")
        if st in DETAIL_MSG:
            L.append(f"  Détails       : {DETAIL_MSG[st]}")
            if st == "collect_error" and d.get("detail_message"):
                L.append(f"                  {d['detail_message']}")
        if d["kind"] == "RTSP seul":
            L.append("  Remarque      : pas d'ONVIF détecté ; le chemin RTSP du flux est à renseigner manuellement "
                     "(voir la documentation du fabricant).")
        if d.get("details"):
            L += ["", render_text(d["details"])]
    if sc["notes"]:
        L += ["", "Remarques :"] + [f"  * {n}" for n in sc["notes"]]
    return "\n".join(L)


def scan_json(res):
    out = json.loads(json.dumps(res, default=str))
    for d in out["devices"]:
        if d.get("details"):
            d["details"].pop("raw", None)
            for stream in d["details"].get("streams", []):
                stream.pop("rtsp_uri_raw", None)  # URI en clair : jamais dans une sortie
    return json.dumps(out, indent=2, ensure_ascii=False)


def frigate_scan_yaml(res, user, password=None, show_secrets=False, prefix=None):
    parts, skipped, used = [], [], set()
    for d in res["devices"]:
        rep = d.get("details")
        if not rep:
            skipped.append((d["ip"], DETAIL_MSG.get(d.get("detail_status"), "sans détails").split(" : ")[0]))
            continue
        model = txt((rep.get("device") or {}).get("Model")) or "camera"
        base = re.sub(r"\W+", "_", model.lower()).strip("_") or "camera"
        name = (prefix + "_" if prefix else "") + f"{base}_{d['ip'].split('.')[-1]}"
        n, k = name, 2
        while n in used:
            n, k = f"{name}_{k}", k + 1
        used.add(n)
        p = frigate_parts(rep, user, n, password, show_secrets)
        if not p:
            skipped.append((d["ip"], "aucun flux H.264/H.265 exploitable"))
            continue
        parts.append((d, n, p))
    if not parts:
        return "# Aucune caméra avec un flux H.264/H.265 exploitable (voir --format text pour le détail)."
    out = frigate_header(parts[0][2]["real"], any(p["creds_in_path"] for _, _, p in parts))
    if len(parts) > 1:
        out.append("# Mêmes identifiants appliqués à toutes les caméras : adapter si certaines ont des comptes différents.")
    out += ["go2rtc:", "  streams:"]
    for _, _, p in parts:
        out += p["streams"]
    out += ["", "cameras:"]
    for i, (_, _, p) in enumerate(parts):
        out += ([""] if i else []) + p["camera"]
    out.append("")
    for d, n, p in parts:
        out += [f"# --- {n} ({d['ip']}) ---"] + p["comments"]
    for ip, why in skipped:
        out.append(f"# non inclus : {ip} ({why})")
    return "\n".join(out)


def check_output_path(path):
    """Vérifie tôt que le fichier de sortie est écrivable (évite de perdre un long scan). Message d'erreur ou None."""
    if not path or path == "-":
        return None
    if os.path.isdir(path):
        return f"{path} est un dossier : indiquer un nom de fichier"
    d = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(d):
        return f"le dossier {d} n'existe pas"
    if not os.access(d, os.W_OK) or (os.path.exists(path) and not os.access(path, os.W_OK)):
        return f"droits insuffisants pour écrire {path}"
    return None


def write_output(out, path, secret=False):
    """Écrit la sortie dans `path` (stdout si vide ou '-'). Avec des secrets en clair, le fichier est en 0600
    dès l'écriture, même s'il existait avec des droits plus larges. Retourne True si la sortie est livrée."""
    if not path or path == "-":
        print(out)
        return True
    existed = os.path.exists(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o666)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if secret and hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), 0o600)
            f.write(out + "\n")
        if secret:
            os.chmod(path, 0o600)
    except OSError as e:
        print(f"Erreur : écriture impossible dans {path} : {e.strerror or e}", file=sys.stderr)
        if not secret:  # un résultat contenant des identifiants n'est jamais affiché à la place du fichier
            print("Résultat affiché à l'écran à la place :", file=sys.stderr)
            print(out)
        return False
    info = [f"{len(out.encode('utf-8')) + 1} octets"]
    if existed:
        info.append("fichier existant remplacé")
    if secret:
        info.append("droits 600, contient des identifiants en clair")
    print(f"Résultat enregistré dans {path} ({', '.join(info)})", file=sys.stderr)
    return True


def run_scan(args, user, password):
    try:
        res = scan_lan(args, user, password)
    except ValueError as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return 2
    if args.format == "json":
        out = scan_json(res)
    elif args.format == "frigate":
        out = frigate_scan_yaml(res, user, password, args.show_secrets, args.name)
    else:
        out = render_scan_text(res)
    if not write_output(out, args.out, secret=args.show_secrets):
        return 3
    return 0 if res["devices"] else 1




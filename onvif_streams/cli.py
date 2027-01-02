from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import sys

from . import common
from .capabilities import render_test_report, run_capability_tests
from .common import (
    Client,
    DEFAULT_SCAN_PORTS,
    MAX_AUTH_FAILURES,
    OnvifError,
    OnvifHttpNotFoundError,
    __version__,
    fmt_host,
    port_number,
    positive_float,
    positive_int,
    txt,
    worker_count,
)
from .discovery import check_access, discover
from .inventory import collect
from .management import (
    change_onvif_password,
    configuration_inventory,
    configure_dns,
    configure_gateway,
    configure_hostname,
    configure_ipv4,
    configure_ntp,
    factory_reset,
    render_configuration_table,
)
from .rendering import (
    check_output_path,
    frigate_yaml,
    render_text,
    run_scan,
    write_output,
)
from .reports import write_html_report

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    """Point d'entrée : exécute la commande et transforme les erreurs attendues en messages clairs."""
    try:
        return _main()
    except OnvifHttpNotFoundError as exc:
        print("\nERREUR HTTP 404 : l'endpoint ONVIF n'a pas été trouvé.", file=sys.stderr)
        print(f"Requête concernée : {exc}", file=sys.stderr)
        print("L'opération est interrompue pour éviter de produire un résultat incomplet.", file=sys.stderr)
        print("Vérifier le port TCP ONVIF de la caméra, puis relancer en le précisant avec -p PORT "
              f"(exemple : python3 {os.path.basename(sys.argv[0])} ADRESSE -p 8899 -u UTILISATEUR).", file=sys.stderr)
        return 2
    except (OnvifError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrompu.", file=sys.stderr)
        return 130


def _main():
    ap = argparse.ArgumentParser(
        description="Interroge une caméra ONVIF (flux, codecs, URI RTSP...) ou recherche les caméras du réseau local.")
    ap.add_argument("host", nargs="?", help="IP ou nom d'hôte de la caméra")
    ap.add_argument("-p", "--port", type=port_number, default=None,
                     help="port TCP du service ONVIF (si omis : 80, ou 443 avec --https ; selon la caméra, "
                          "souvent 8000, 8080, 8899, 2020...)")
    ap.add_argument("-u", "--user")
    ap.add_argument("-P", "--password", help="sinon variable ONVIF_PASSWORD, sinon invite interactive")
    ap.add_argument("--https", action="store_true")
    ap.add_argument("--insecure", action="store_true", help="ne pas vérifier le certificat TLS")
    ap.add_argument("--device-url", help="URL complète du service Device (défaut /onvif/device_service)")
    ap.add_argument("--timeout", type=positive_float, default=8.0)
    ap.add_argument("--format", choices=("text", "json", "frigate"), default="text")
    ap.add_argument("--options", action="store_true",
                    help="récupère aussi GetVideoEncoderConfigurationOptions (capacités max, verbeux)")
    ap.add_argument("--force-host", action="store_true",
                    help="remplace toujours l'hôte des URI RTSP/snapshot par l'adresse interrogée")
    ap.add_argument("--name", help="nom de caméra pour la sortie Frigate (avec --scan : préfixe des noms)")
    ap.add_argument("--discover", action="store_true",
                    help="WS-Discovery seul (multicast sur chaque interface locale) et quitte")
    ap.add_argument("--iface", help="IP locale de l'interface à utiliser pour --discover / --scan")
    sc = ap.add_argument_group("recherche automatique sur le réseau local")
    sc.add_argument("--scan", nargs="?", const="auto", metavar="CIDR",
                    help="détecte les caméras du réseau : sans valeur, sous-réseaux locaux ; sinon "
                         "CIDR[,CIDR...] (ex. 192.168.0.0/24). Réseaux privés/locaux uniquement. "
                         "Avec -u/-P, collecte aussi flux et URI RTSP de chaque caméra ONVIF")
    sc.add_argument("--scan-ports", metavar="LISTE",
                    help="ports TCP à sonder, ex. 80,554,8000-8100 (défaut : "
                         + ",".join(str(p) for p in DEFAULT_SCAN_PORTS) + ")")
    sc.add_argument("--connect-timeout", type=positive_float, default=0.6, help="délai de connexion TCP en secondes (0.6)")
    sc.add_argument("--workers", type=worker_count, default=64, help="connexions TCP simultanées (64) ; baisser si le réseau est fragile")
    sc.add_argument("--max-hosts", type=positive_int, default=1024, help="nombre maximal d'hôtes balayés (1024)")
    sc.add_argument("--wsd-timeout", type=positive_float, default=3.0, help="attente des réponses WS-Discovery en secondes (3)")
    sc.add_argument("--no-unicast-wsd", action="store_true", help="n'envoie pas de sondes WS-Discovery unicast")
    sc.add_argument("--no-details", action="store_true", help="liste seulement les équipements, sans collecte ONVIF détaillée")
    mg = ap.add_argument_group("administration et configuration ONVIF")
    mg.add_argument("--config-list", action="store_true", help="inventorie les réglages, services et options ONVIF accessibles et les affiche en tableau")
    mg.add_argument("--ntp", action="append", default=[], metavar="SERVEUR", help="configure un serveur NTP (répéter pour plusieurs serveurs)")
    mg.add_argument("--ntp-dhcp", action="store_true", help="obtient les serveurs NTP via DHCP")
    mg.add_argument("--ntp-no-activate", action="store_true", help="configure les serveurs sans basculer l'horloge en mode NTP")
    mg.add_argument("--set-ip", metavar="dhcp|IP/PREFIXE", help="configure l'IPv4 en DHCP ou statique, ex. 192.168.1.50/24")
    mg.add_argument("--gateway", help="passerelle IPv4 à appliquer avec --set-ip")
    mg.add_argument("--set-gateway", help="configure la passerelle IPv4/IPv6 indépendamment")
    mg.add_argument("--set-hostname", help="configure le nom d'hôte de la caméra")
    mg.add_argument("--set-dns", action="append", default=[], metavar="SERVEUR",
                    help="configure un serveur DNS (répéter pour plusieurs serveurs)")
    mg.add_argument("--dns-dhcp", action="store_true", help="obtient les DNS via DHCP")
    mg.add_argument("--change-password", metavar="UTILISATEUR", help="change le mot de passe ONVIF de cet utilisateur (authentification admin requise)")
    mg.add_argument("--factory-reset", choices=("soft", "hard"), help="réinitialisation usine ONVIF ; hard peut aussi effacer la configuration réseau")
    mg.add_argument("--yes-reset", action="store_true", help="confirme explicitement --factory-reset sans invite interactive")
    tg = ap.add_argument_group("tests fonctionnels des capacités annoncées")
    tg.add_argument("--capability-test", action="store_true", help="campagne automatique non intrusive des capacités détectées")
    tg.add_argument("--test-all", action="store_true", help="teste toutes les familles : vidéo, audio, événements, détection, PTZ, image et réseau")
    tg.add_argument("--test-video", action="store_true", help="teste les flux vidéo et SDP RTSP")
    tg.add_argument("--test-audio", action="store_true", help="teste les sources, sorties et pistes audio")
    tg.add_argument("--test-audio-duplex", action="store_true", help="évalue les indices de bidirectionnalité audio et le backchannel")
    tg.add_argument("--test-detection", action="store_true", help="inventorie les analyses et écoute les événements de détection")
    tg.add_argument("--test-events", action="store_true", help="teste les topics et la souscription PullPoint")
    tg.add_argument("--test-motion", action="store_true", help="valide l'abonnement PullPoint aux événements de mouvement et explique les URL à utiliser")
    tg.add_argument("--test-push", action="store_true", help="valide l'abonnement Subscribe (push) : ouvre une URL de rappel locale que la caméra doit pouvoir joindre")
    tg.add_argument("--event-topic", action="append", metavar="TOPIC", help="topic ONVIF à demander, sans préfixe (ex. RuleEngine/CellMotionDetector/Motion) ; répétable ; par défaut : topics contenant « Motion »")
    tg.add_argument("--callback-host", metavar="ADRESSE", help="adresse de cette machine communiquée à la caméra pour --test-push (NAT, Docker) ; par défaut : l'adresse locale qui joint la caméra")
    tg.add_argument("--callback-port", type=port_number, default=0, metavar="PORT", help="port d'écoute local de --test-push (par défaut : choisi automatiquement)")
    tg.add_argument("--test-ptz", action="store_true", help="teste la découverte PTZ sans déplacer la caméra")
    tg.add_argument("--test-imaging", action="store_true", help="teste la lecture des réglages d'image")
    tg.add_argument("--test-network", action="store_true", help="teste la lecture des paramètres réseau et de l'horloge")
    tg.add_argument("--test-ptz-active", action="store_true", help="effectue un très bref mouvement PTZ, après confirmation explicite")
    tg.add_argument("--detection-window", type=positive_int, default=0, metavar="SECONDES", help="durée d'écoute des événements ; provoquer manuellement les scènes pendant cette fenêtre")
    ap.add_argument("--version", action="version", version=f"onvif_streams {__version__}")
    ap.add_argument("--no-progress", action="store_true",
                    help="désactive les messages décrivant les actions en cours")
    ap.add_argument("--show-secrets", action="store_true",
                    help="désactive le masquage des identifiants présents dans les URI RTSP et snapshot (sorties sensibles)")
    ap.add_argument("--debug", action="store_true",
                    help="affiche les échanges SOAP sur stderr (peut contenir des identifiants : à relire avant partage)")
    ap.add_argument("--html-report", metavar="FICHIER",
                    help="génère en plus un rapport HTML autonome pour une campagne de tests")
    ap.add_argument("-o", "--out", metavar="FICHIER",
                    help="enregistre le résultat dans ce fichier au lieu de l'afficher (valable pour tous les modes ; "
                         "'-' = écran). Avec --show-secrets, le fichier est créé en 0600")
    args = ap.parse_args()
    requested_admin = bool(args.config_list or args.ntp or args.ntp_dhcp or args.set_ip or args.set_gateway
                           or args.set_hostname or args.set_dns or args.dns_dhcp
                           or args.change_password or args.factory_reset)
    requested_tests = bool(args.capability_test or args.test_all or args.test_video or args.test_audio
                           or args.test_audio_duplex or args.test_detection or args.test_events or args.test_motion or args.test_push
                           or args.test_ptz or args.test_imaging or args.test_network or args.test_ptz_active)
    if args.test_ptz_active and not (args.test_ptz or args.test_all or args.capability_test):
        ap.error("--test-ptz-active nécessite --test-ptz, --test-all ou --capability-test")
    if args.detection_window and not (args.test_detection or args.test_events or args.test_motion or args.test_push
                                      or args.test_all or args.capability_test):
        ap.error("--detection-window nécessite un test d'événements ou de détection")
    if args.gateway and not args.set_ip:
        ap.error("--gateway nécessite --set-ip")
    if args.gateway and args.set_gateway:
        ap.error("utiliser --gateway ou --set-gateway, pas les deux")
    if args.set_dns and args.dns_dhcp:
        ap.error("--set-dns et --dns-dhcp sont incompatibles")
    if args.ntp and args.ntp_dhcp:
        ap.error("--ntp et --ntp-dhcp sont incompatibles")
    if args.yes_reset and not args.factory_reset:
        ap.error("--yes-reset nécessite --factory-reset")
    if requested_admin and args.scan is not None:
        ap.error("les opérations d'administration s'appliquent à un seul équipement, pas à --scan")
    if requested_tests and args.scan is not None:
        ap.error("les tests fonctionnels s'appliquent à un seul équipement, pas à --scan")
    if requested_admin and requested_tests:
        ap.error("ne pas combiner les opérations d'administration et les tests fonctionnels dans la même exécution")
    if (requested_admin or requested_tests) and args.format == "frigate":
        ap.error("--format frigate est incompatible avec les opérations d'administration et les tests")
    common.SHOW_SECRETS = args.show_secrets
    common.PROGRESS_ENABLED = not args.no_progress

    if args.html_report and not requested_tests:
        ap.error("--html-report nécessite une campagne de tests (--test-all, --test-video, etc.)")
    if args.html_report and args.out and os.path.abspath(args.html_report) == os.path.abspath(args.out):
        ap.error("--html-report et --out doivent désigner deux fichiers différents")
    if args.html_report:
        err = check_output_path(args.html_report)
        if err:
            print(f"Erreur : fichier de rapport HTML invalide : {err}", file=sys.stderr)
            return 2
    if args.out:
        err = check_output_path(args.out)
        if err:
            print(f"Erreur : fichier de sortie invalide : {err}", file=sys.stderr)
            return 2

    if args.discover:
        if args.format == "frigate":
            ap.error("--format frigate n'a pas de sens avec --discover (utiliser --scan -u ... --format frigate)")
        res = discover(iface=args.iface)
        if args.format == "json":
            out = json.dumps(res, indent=2, ensure_ascii=False)
        else:
            out = "\n".join(f"{r['ip']:<16} {r['name'] or '?':<20} {r['hardware'] or '?':<20} "
                            f"{','.join(r['profiles'])}  {' '.join(r['xaddrs'])}" for r in res)
        if not res:
            print("Aucune caméra trouvée (le multicast ne traverse pas VLAN/routeurs ni toujours un bridge Docker ; "
                  "essayer --iface).", file=sys.stderr)
            if args.format == "json":
                write_output(out, args.out)  # "[]" : JSON valide pour un script qui relit le fichier
            return 1
        return 0 if write_output(out, args.out) else 3

    if args.scan is not None and args.host:
        ap.error("host et --scan sont incompatibles (pour une seule caméra : --scan IP, ou omettre --scan)")
    if args.iface:
        try:
            ipaddress.IPv4Address(args.iface)
        except ipaddress.AddressValueError:
            ap.error("--iface doit être une adresse IPv4 locale valide")
    if args.scan is None and not args.host:
        ap.error("host requis (ou --discover / --scan)")
    # Conserver l'information indiquant si le port a été explicitement fourni.
    args.port_explicit = args.port is not None
    if args.port is None:
        args.port = 443 if args.https else 80
    password = args.password or os.environ.get("ONVIF_PASSWORD")
    if args.user and password is None:
        password = getpass.getpass(f"Mot de passe ONVIF de {args.user} : ")

    if args.scan is not None:
        return run_scan(args, args.user, password)

    scheme = "https" if args.https else "http"
    device_url = args.device_url or f"{scheme}://{fmt_host(args.host)}:{args.port}/onvif/device_service"
    cl = Client(args.user, password, args.timeout, args.insecure, args.debug)
    if args.user:
        # Protection anti-verrouillage : au plus MAX_AUTH_FAILURES refus d'authentification, puis arrêt.
        cl.max_auth_failures = MAX_AUTH_FAILURES
        status, msg = check_access(cl, device_url)
        if status == "auth":
            print(f"Erreur : {msg}", file=sys.stderr)
            print(f"Authentification refusée après {cl.auth_failures} essai(s) : arrêt pour éviter de verrouiller "
                  "le compte. Vérifier l'identifiant, le mot de passe et les droits du compte ONVIF "
                  "(il peut différer du compte de l'interface web).", file=sys.stderr)
            return 2
    if requested_tests:
        # Un déplacement physique exige une confirmation indépendante de l'option CLI.
        if args.test_ptz_active:
            try:
                typed = input(f"ATTENTION : un bref mouvement PTZ sera envoyé à {args.host}. Saisir exactement {args.host!r} pour confirmer : ")
            except EOFError:
                typed = ""
            if typed != args.host:
                print("Test PTZ actif annulé ; les autres tests non intrusifs continuent.", file=sys.stderr)
                args.test_ptz_active = False
            else:
                cl.allow_active_ptz = True
        # Les options enrichissent l'inventaire de capacités ; aucune configuration n'est modifiée.
        args.options = True
        # Un HTTP 404 est traité par main() : la campagne s'arrête sans produire de rapport incomplet.
        common.progress(f"Démarrage de la campagne sur {args.host}:{args.port} (service ONVIF)")
        rep = collect(args, cl, args.host, device_url)
        report = run_capability_tests(cl, rep, args)
        common.progress("Préparation des résultats et des rapports")
        for stream in rep.get("streams", []):
            stream.pop("rtsp_uri_raw", None)  # secrets only kept in memory during the RTSP probe
        if args.format == "json":
            out = json.dumps({"device": rep, "capability_tests": report}, indent=2, ensure_ascii=False, default=str)
        else:
            out = render_test_report(report)
        if not write_output(out, args.out):
            return 3
        if args.html_report:
            common.progress("Génération du rapport HTML autonome")
            try:
                size = write_html_report(args.html_report, rep, report)
            except OSError as exc:
                print(f"Erreur : génération du rapport HTML impossible : {exc}", file=sys.stderr)
                return 3
            print(f"Rapport HTML enregistré dans {args.html_report} ({size} octets)", file=sys.stderr)
        common.progress("Traitement terminé")
        return 0 if any(t["status"] == "PASS" for t in report["tests"]) else 2
    if requested_admin:
        if not args.user:
            ap.error("un compte ONVIF est requis pour administrer un équipement (-u)")
        if args.factory_reset:
            if not args.yes_reset:
                expected = args.host
                try:
                    typed = input(f"ATTENTION : {args.factory_reset.upper()} reset sur {args.host}. "
                                  f"Saisir exactement {expected!r} pour confirmer : ")
                except EOFError:  # entrée non interactive : jamais de reset sans confirmation explicite
                    typed = ""
                if typed != expected:
                    print("Réinitialisation annulée.", file=sys.stderr)
                    return 2
            factory_reset(cl, device_url, args.factory_reset.capitalize())
            print(f"Commande de réinitialisation {args.factory_reset} envoyée à {args.host}.")
            return 0
        if args.ntp or args.ntp_dhcp:
            configure_ntp(cl, device_url, args.ntp, args.ntp_dhcp, not args.ntp_no_activate)
            print("Configuration NTP envoyée.")
        if args.set_ip:
            reboot_needed = configure_ipv4(cl, device_url, args.set_ip, args.gateway)
            print(f"Configuration IPv4 envoyée (RebootNeeded={reboot_needed}). L'adresse de connexion peut changer ; reconnectez-vous à la nouvelle IP.")
        elif args.set_gateway:
            configure_gateway(cl, device_url, args.set_gateway)
            print("Passerelle configurée.")
        if args.set_hostname:
            configure_hostname(cl, device_url, args.set_hostname)
            print("Nom d'hôte configuré.")
        if args.set_dns or args.dns_dhcp:
            configure_dns(cl, device_url, args.set_dns, args.dns_dhcp)
            print("Configuration DNS envoyée.")
        if args.change_password:
            new_pw = getpass.getpass(f"Nouveau mot de passe pour {args.change_password} : ")
            confirm_pw = getpass.getpass("Confirmer le nouveau mot de passe : ")
            if new_pw != confirm_pw:
                print("Les mots de passe ne correspondent pas.", file=sys.stderr)
                return 2
            change_onvif_password(cl, device_url, args.change_password, new_pw)
            print(f"Mot de passe ONVIF modifié pour {args.change_password}. Mettez à jour vos identifiants locaux.")
        if args.config_list:
            inv = configuration_inventory(cl, device_url)
            out = json.dumps(inv, indent=2, ensure_ascii=False) if args.format == "json" else render_configuration_table(inv)
            if not write_output(out, args.out):
                return 3
        return 0
    rep = collect(args, cl, args.host, device_url)
    for stream in rep.get("streams", []):
        stream.pop("rtsp_uri_raw", None)

    if args.format == "json":
        out = json.dumps(rep, indent=2, ensure_ascii=False)
    elif args.format == "frigate":
        name = args.name or re.sub(r"\W+", "_", (txt((rep["device"] or {}).get("Model")) or "camera").lower()).strip("_")
        out = frigate_yaml(rep, args.user, name, password, args.show_secrets)
    else:
        out = render_text(rep)
    written = write_output(out, args.out, secret=args.show_secrets)
    if rep["errors"] and args.format != "text":
        print("\n".join(f"# ! {e}" for e in rep["errors"]), file=sys.stderr)
    if not written:
        return 3
    return 0 if rep["streams"] else 2


if __name__ == "__main__":
    sys.exit(main())

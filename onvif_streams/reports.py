"""Génération de rapports autonomes et partageables."""
from __future__ import annotations

import html
import json
import os
import re
import tempfile
from datetime import datetime, timezone

_SECRET_RE = re.compile(
    r"(?i)(password|passwd|pwd|username|user|token)(=)([^&\s\"'<>]+)"
)
_URL_USERINFO_RE = re.compile(r"(?i)(://)[^/@\s]+:[^/@\s]+@")


def _redact(value):
    """Masque les secrets dans les valeurs textuelles avant publication HTML."""
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, tuple):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        value = _URL_USERINFO_RE.sub(r"\1***:***@", value)
        return _SECRET_RE.sub(lambda m: f"{m.group(1)}=***", value)
    return value


def _e(value):
    return html.escape(str(value if value is not None else ""), quote=True)



def _capability_summary(tests):
    """Regroupe les résultats par famille sans transformer une annonce en validation."""
    labels = {
        "video": "Vidéo / flux RTSP", "audio": "Audio", "events": "Événements ONVIF",
        "detection": "Détection / analytics", "ptz": "PTZ", "imaging": "Imagerie",
        "network": "Réseau",
    }
    status_labels = {
        "PASS": "Accessible / réussi", "PARTIAL": "Partiel", "ANNOUNCED": "Déclaré",
        "FAIL": "Échec", "UNAVAILABLE": "Indisponible", "MANUAL": "À confirmer",
        "NOT_TESTED": "Non testé",
    }
    priority = ("FAIL", "PARTIAL", "MANUAL", "ANNOUNCED", "UNAVAILABLE", "NOT_TESTED", "PASS")
    grouped = {}
    for test in tests:
        family = str(test.get("family") or "other").lower()
        grouped.setdefault(family, []).append(test)
    rows = []
    for family, items in grouped.items():
        statuses = {str(item.get("status", "NOT_TESTED")).upper() for item in items}
        if len(statuses) > 1:
            status = "PARTIAL" if "PASS" in statuses else next((x for x in priority if x in statuses), "NOT_TESTED")
            assessment = status_labels[status] + " (résultats hétérogènes)"
        else:
            status = next(iter(statuses), "NOT_TESTED")
            assessment = status_labels.get(status, status)
        details = []
        for item in items:
            name = str(item.get("name") or "Test")
            state = str(item.get("status_label") or item.get("status") or "")
            details.append(f"{name} : {state}")
        rows.append({"family": family, "label": labels.get(family, family.capitalize()),
                     "status": status, "assessment": assessment, "count": len(items),
                     "details": "; ".join(details)})
    order = ["video", "audio", "events", "detection", "ptz", "imaging", "network"]
    rows.sort(key=lambda row: order.index(row["family"]) if row["family"] in order else len(order))
    return rows


def _configuration_advice(tests, device):
    """Conseils prudents dérivés des résultats observés, sans supposer la marque."""
    advice = []
    def add(key, title, text):
        if key not in seen:
            seen.add(key)
            advice.append((title, text))
    seen = set()
    by_family = {}
    for test in tests:
        by_family.setdefault(str(test.get("family") or "").lower(), []).append(test)
    all_text = " ".join(str(t.get("detail") or "") for t in tests).lower()
    evidence_text = json.dumps([t.get("evidence", []) for t in tests], ensure_ascii=False, default=str).lower()

    if "duplicate" in all_text or "dupliqu" in all_text or "duplicates" in evidence_text:
        add("network-duplicate", "Vérifier les interfaces réseau",
            "Plusieurs interfaces semblent déclarer une même adresse IP. Contrôler le DHCP, les adresses statiques, les masques et les interfaces réellement raccordées. Ne modifier l'adressage qu'après avoir confirmé le chemin d'accès et prévu un moyen de récupération.")

    video = by_family.get("video", [])
    if any(t.get("status") in ("FAIL", "PARTIAL", "UNAVAILABLE") for t in video):
        if "401" in all_text or "authentification" in all_text:
            add("video-auth", "Contrôler l'authentification RTSP",
                "Le serveur RTSP répond mais l'accès semble soumis à authentification. Vérifier le compte autorisé pour le service RTSP et les droits de lecture. Le compte ONVIF et le compte RTSP peuvent être distincts.")
        if "uri" in all_text or "describe" in all_text or "rtsp" in all_text:
            add("video-stream", "Contrôler le service et les profils RTSP",
                "Vérifier que le service RTSP est activé, que le profil ONVIF possède une source vidéo et que l'URI retournée est exploitable. Le port RTSP est distinct du port ONVIF indiqué avec -p ; ne pas les intervertir.")
    if any(t.get("status") == "ANNOUNCED" for t in video):
        add("video-announced", "Valider les flux vidéo en lecture réelle",
            "Les paramètres vidéo annoncés ne suffisent pas à prouver le décodage. Ouvrir chaque flux dans un lecteur compatible et, si nécessaire, réaliser ensuite un test RTP/décodage prolongé.")

    audio = by_family.get("audio", [])
    if audio and any(t.get("status") in ("ANNOUNCED", "PARTIAL", "MANUAL", "FAIL") for t in audio):
        add("audio", "Vérifier la chaîne audio",
            "Contrôler l'activation du microphone et/ou du haut-parleur, les sources et sorties audio, ainsi que le codec configuré. Un résultat ONVIF ou SDP ne valide pas à lui seul l'écoute du microphone ni la diffusion sonore ; effectuer un essai réel contrôlé.")

    events = by_family.get("events", [])
    if events and any(t.get("status") in ("ANNOUNCED", "MANUAL", "PARTIAL") for t in events):
        add("events", "Confirmer la réception des événements",
            "Si les événements sont attendus, vérifier leur activation dans la caméra et provoquer un événement connu pendant la fenêtre d'écoute. Une souscription créée sans notification ne prouve pas qu'un événement a été émis.")

    detection = by_family.get("detection", [])
    if detection and any(t.get("status") in ("ANNOUNCED", "MANUAL", "PARTIAL") for t in detection):
        add("detection", "Valider les fonctions d'analyse",
            "Les fonctions d'analyse déclarées doivent être vérifiées sur une scène réelle : activer les règles nécessaires dans la caméra, puis provoquer le passage ou le mouvement attendu pendant la fenêtre de test. Vérifier également que les événements correspondants sont publiés.")

    ptz = by_family.get("ptz", [])
    if ptz and any(t.get("status") in ("ANNOUNCED", "MANUAL", "PARTIAL") for t in ptz):
        add("ptz", "Vérifier les fonctions PTZ avec prudence",
            "Confirmer les droits PTZ, les limites mécaniques et les préréglages dans l'interface de la caméra. Le test passif ne commande aucun mouvement ; ne lancer un essai actif que si le déplacement est souhaité et la zone dégagée.")

    imaging = by_family.get("imaging", [])
    if imaging and any(t.get("status") in ("PARTIAL", "FAIL", "UNAVAILABLE") for t in imaging):
        add("imaging", "Contrôler les réglages d'image",
            "Si l'image est insatisfaisante, examiner exposition, balance des blancs, compensation de contre-jour, netteté et mode jour/nuit depuis l'interface d'administration. Les résultats de lecture ne justifient pas à eux seuls une modification automatique.")

    network = by_family.get("network", [])
    if network and any(t.get("status") in ("PARTIAL", "FAIL") for t in network):
        add("network", "Revoir la configuration réseau",
            "Vérifier l'adresse IP, le masque, la passerelle, le DNS et le mode DHCP/statique. Comparer les valeurs déclarées par ONVIF avec l'adresse réellement utilisée pour joindre la caméra avant toute correction.")

    if any(t.get("status") in ("FAIL", "PARTIAL") for t in tests):
        add("details", "Traiter les anomalies en priorité",
            "Commencer par les tests en échec ou partiels et consulter leurs éléments de preuve détaillés. Vérifier d'abord connectivité, port du service, authentification et activation de la fonction ; ne changer qu'un paramètre à la fois, puis relancer la campagne pour mesurer l'effet.")
    if any(t.get("status") == "ANNOUNCED" for t in tests):
        add("announced", "Distinguer capacité annoncée et fonction opérationnelle",
            "Une capacité déclarée par la caméra n'est pas nécessairement utilisable. Ne la considérer comme opérationnelle qu'après un test fonctionnel adapté et reproductible.")
    if not tests:
        add("none", "Compléter le diagnostic",
            "Aucun test de capacité n'est présent dans ce rapport. Relancer une campagne avec les familles de tests souhaitées, par exemple --test-all.")
    if not advice:
        add("ok", "Aucune correction prioritaire détectée",
            "Les tests exécutés ne font pas ressortir d'anomalie nécessitant une correction immédiate. Cela ne remplace pas une validation en conditions réelles des fonctions utilisées au quotidien.")
    return advice


def render_html_report(device, report):
    """Produit un rapport HTML autonome, sans dépendance ni ressource distante."""
    device = _redact(device or {})
    report = _redact(report or {})
    tests = report.get("tests", [])
    summary = report.get("summary", {})
    target = device.get("target") or report.get("target") or "caméra inconnue"
    dev = device.get("device") or {}
    generated = report.get("generated_at") or datetime.now(timezone.utc).isoformat()
    status_classes = {
        "PASS": "pass", "PARTIAL": "partial", "ANNOUNCED": "announced",
        "FAIL": "fail", "UNAVAILABLE": "muted", "MANUAL": "manual",
        "NOT_TESTED": "muted",
    }
    cards = []
    for test in tests:
        status = test.get("status", "NOT_TESTED")
        evidence = test.get("evidence") or []
        evidence_html = ""
        if evidence:
            evidence_html = "<details><summary>Voir les éléments de preuve</summary><pre>" + _e(
                json.dumps(evidence, ensure_ascii=False, indent=2, default=str)
            ) + "</pre></details>"
        cards.append(
            '<article class="test">'
            '<div class="testhead"><span class="pill ' + status_classes.get(status, "muted") + '">' +
            _e(test.get("status_label") or status) + '</span><span class="level">' +
            _e(test.get("level_label") or test.get("level") or "NON ÉTABLI") + '</span></div>'
            '<div class="family">' + _e(test.get("family", "autre")) + '</div>'
            '<h3>' + _e(test.get("name", "Test sans nom")) + '</h3>'
            '<p>' + _e(test.get("detail", "Aucun détail fourni.")) + '</p>' + evidence_html +
            '</article>'
        )
    if not cards:
        cards.append('<p>Aucun test détaillé disponible.</p>')
    counts = []
    labels = {"PASS": "Validés", "PARTIAL": "Partiels", "ANNOUNCED": "Annoncés",
              "FAIL": "Échecs", "UNAVAILABLE": "Indisponibles", "MANUAL": "À confirmer",
              "NOT_TESTED": "Non testés"}
    for key, label in labels.items():
        count = summary.get(key, 0)
        if count:
            counts.append(f'<div class="metric"><strong>{int(count)}</strong><span>{_e(label)}</span></div>')
    if not counts:
        counts.append('<div class="metric"><strong>0</strong><span>Aucun résultat</span></div>')
    info = []
    for key, label in (("Manufacturer", "Fabricant"), ("Model", "Modèle"),
                       ("FirmwareVersion", "Firmware"), ("SerialNumber", "N° de série"),
                       ("HardwareId", "Identifiant matériel")):
        if dev.get(key):
            info.append(f'<div><dt>{_e(label)}</dt><dd>{_e(dev[key])}</dd></div>')
    streams = device.get("streams") or []
    stream_rows = []
    for stream in streams:
        video = stream.get("video") or {}
        stream_rows.append('<tr><td>' + _e(stream.get("name")) + '</td><td>' +
                           _e(stream.get("api")) + '</td><td>' +
                           _e(video.get("codec")) + '</td><td>' +
                           _e(f"{video.get('width') or '?'} × {video.get('height') or '?'}") +
                           '</td><td>' + _e(stream.get("rtsp_uri") or "URI non disponible") + '</td></tr>')
    stream_table = ("<table><thead><tr><th>Profil</th><th>API</th><th>Codec</th><th>Résolution</th><th>URI RTSP masquée</th></tr></thead><tbody>" +
                    "".join(stream_rows) + "</tbody></table>") if stream_rows else "<p>Aucun flux inventorié.</p>"
    proof_levels = report.get("evidence_levels") or {}
    proof_labels = (("DECLARED", "Déclarés"), ("ACCESSIBLE", "Accessibles"),
                    ("VALIDATED", "Validés"), ("INCONCLUSIVE", "Non établis"))
    proof_metrics = "".join(
        f'<div class="metric"><strong>{int(proof_levels.get(key, 0))}</strong><span>{_e(label)}</span></div>'
        for key, label in proof_labels if proof_levels.get(key, 0)
    )
    guide = report.get("subscription_guide") or []
    guide_html = ("<section><h2>Comment s'abonner aux événements de cette caméra</h2><pre>"
                  + _e(chr(10).join(guide)) + "</pre></section>") if guide else ""
    limitations = report.get("limitations") or []
    limitations_html = "<ul>" + "".join(f"<li>{_e(x)}</li>" for x in limitations) + "</ul>" if limitations else "<p>Aucune limite particulière documentée.</p>"
    capability_rows = _capability_summary(tests)
    capability_table = ("<table><thead><tr><th>Famille de capacité</th><th>Évaluation</th><th>Nombre de contrôles</th><th>Détail des contrôles</th></tr></thead><tbody>" +
        "".join('<tr><td><strong>' + _e(row["label"]) + '</strong></td><td><span class="pill ' + status_classes.get(row["status"], "muted") + '">' + _e(row["assessment"]) + '</span></td><td>' + str(row["count"]) + '</td><td>' + _e(row["details"]) + '</td></tr>' for row in capability_rows) +
        "</tbody></table>") if capability_rows else "<p>Aucune capacité n'a été testée.</p>"
    advice = _configuration_advice(tests, device)
    advice_html = '<ol class="advice">' + "".join('<li><strong>' + _e(title) + '</strong><p>' + _e(body) + '</p></li>' for title, body in advice) + "</ol>"
    return f'''<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rapport ONVIF — {_e(target)}</title>
<style>
:root{{color-scheme:light;--ink:#17212b;--muted:#607080;--line:#dce3e9;--paper:#f4f7f9;--card:#fff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1100px;margin:32px auto;padding:0 20px}}header{{padding:28px;background:#142b3b;color:white;border-radius:16px}}
header h1{{margin:0 0 6px;font-size:26px}}header p{{margin:0;color:#d4e0e8}}section{{margin:22px 0;padding:22px;background:var(--card);border:1px solid var(--line);border-radius:14px}}
h2{{font-size:19px;margin:0 0 16px}}.metrics{{display:flex;flex-wrap:wrap;gap:12px}}.metric{{min-width:110px;padding:12px 16px;background:#f2f5f7;border-radius:10px;display:grid}}
.metric strong{{font-size:25px}}.metric span,.muted,.level{{color:var(--muted)}}dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:0}}
dt{{font-size:12px;color:var(--muted)}}dd{{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}}table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{padding:9px;border-bottom:1px solid var(--line);text-align:left;overflow-wrap:anywhere}}th{{background:#f2f5f7}}
.advice{{padding-left:22px}}.advice li{{padding:8px 0}}.advice p{{margin:3px 0 8px}}.test{{padding:16px 0;border-bottom:1px solid var(--line)}}.test:last-child{{border:0}}.testhead{{display:flex;gap:10px;align-items:center}}.pill{{font-size:12px;font-weight:700;padding:3px 9px;border-radius:99px;background:#e8edf1}}.pass{{background:#dff3e7;color:#17633a}}.partial,.manual{{background:#fff0d6;color:#81520a}}.announced{{background:#e5efff;color:#28518a}}.fail{{background:#ffe3e3;color:#922c2c}}.family{{margin-top:8px;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}}h3{{margin:3px 0 5px;font-size:16px}}.test p{{margin:4px 0 8px}}details{{margin-top:8px}}summary{{cursor:pointer;color:#28518a}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f5f7;padding:12px;border-radius:8px;font-size:12px}}footer{{color:var(--muted);font-size:12px;padding:10px 0 28px}}
@media print{{body{{background:white}}main{{margin:0;max-width:none}}section,header{{break-inside:avoid}}header{{background:#142b3b!important;print-color-adjust:exact}}}}
</style></head><body><main>
<header><h1>Rapport de tests ONVIF</h1><p>Équipement : <strong>{_e(target)}</strong> · Moteur { _e(report.get('version') or 'inconnu') }</p><p>Généré le {_e(generated)}</p></header>
<section><h2>Synthèse de la campagne</h2><div class="metrics">{''.join(counts)}</div><h3>Niveaux de preuve</h3><div class="metrics">{proof_metrics or '<span class="muted">Aucun niveau renseigné</span>'}</div></section>
<section><h2>Identification de l'équipement</h2><dl>{''.join(info) or '<div><dd>Informations non disponibles</dd></div>'}</dl></section>
<section><h2>Flux détectés</h2>{stream_table}</section>
<section><h2>Détail des tests ({len(tests)})</h2>{''.join(cards)}</section>
{guide_html}
<section><h2>Limites et précautions d'interprétation</h2>{limitations_html}</section>
<section><h2>Synthèse des capacités</h2><p class="muted">Évaluation par famille, basée uniquement sur les contrôles réellement exécutés.</p>{capability_table}</section>
<section><h2>Conseils d'utilisation et pistes de correction</h2><p class="muted">Recommandations conditionnelles dérivées des résultats. Aucune modification n'est appliquée automatiquement à la caméra.</p>{advice_html}</section>
<footer>Rapport autonome généré par onvif_streams. Les niveaux DÉCLARÉ, ACCESSIBLE et VALIDÉ ne sont pas interchangeables. Vérifier les éléments de preuve avant de conclure au fonctionnement réel.</footer>
</main></body></html>'''


def write_html_report(path, device, report):
    """Écriture atomique du rapport HTML ; ne laisse pas un fichier partiel."""
    content = render_html_report(device, report)
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, temp_path = tempfile.mkstemp(prefix=".onvif-report-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.write("\n")
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise
    return len(content.encode("utf-8"))

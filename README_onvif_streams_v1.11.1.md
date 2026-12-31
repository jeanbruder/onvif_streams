# onvif_streams 1.11.1

Outil Python d'inventaire, de découverte et de test des équipements ONVIF/RTSP. Cette version enrichit le rapport HTML avec une synthèse par famille de capacités et des conseils d'utilisation ou de correction fondés sur les résultats observés.

## Nouveautés 1.11.1

Version de correction : compatibilité réelle Python 3.8+, sortie JSON du scan sans mot de passe, scan résistant aux erreurs d'une caméra, protection anti-verrouillage en collecte simple, Digest RTSP conforme. Détail dans le fichier CHANGELOG.

## Nouveautés 1.11.0

### Synthèse finale des capacités dans le rapport HTML

Le rapport `--html-report` se termine désormais par :

- un tableau récapitulatif des familles vidéo/RTSP, audio, événements, détection, PTZ, imagerie et réseau ;
- une évaluation par famille, le nombre de contrôles et le détail des résultats ;
- des conseils d'utilisation et des pistes de correction adaptées aux anomalies observées ;
- des avertissements lorsque les fonctions sont seulement annoncées et non validées.

Les recommandations sont indicatives et conditionnelles. Le programme ne modifie jamais automatiquement la configuration de la caméra.

## Exemple

```bash
python3 onvif_streams_v1.11.1.py 192.168.0.122 \
  -p 8899 -u admin --test-all \
  --format json -o camera-tests.json \
  --html-report camera-tests.html
```

Le port `-p` est le port TCP ONVIF, distinct du port RTSP (souvent 554). Le mot de passe est demandé interactivement si `-u` est fourni sans `-P`.

## Fonctionnalités

- Découverte WS-Discovery et scan TCP.
- Inventaire ONVIF Media1/Media2, profils, sources, codecs, résolutions et URI RTSP.
- Sondes RTSP OPTIONS/DESCRIBE et analyse SDP ; déduplication des URI identiques Media1/Media2.
- Tests de capacités vidéo, audio, événements, détection, PTZ, imagerie et réseau.
- Niveaux de preuve distincts : `DECLARED`, `ACCESSIBLE`, `VALIDATED`, `INCONCLUSIVE`.
- Suivi d'avancement horodaté dans le terminal, sur stderr ; désactivation possible avec `--no-progress`.
- Arrêt immédiat de la campagne en cas de réponse HTTP 404 sur un appel SOAP ONVIF, avec demande de relancer en précisant `-p PORT`.
- Rapport HTML autonome, consultable hors ligne, imprimable et avec masquage des secrets.
- Aucune modification persistante pendant une campagne de tests de capacités.

## Installation et exécution

Python 3.8 ou supérieur (testé de 3.8 à 3.13), bibliothèque standard uniquement. Sur certains systèmes, `python` désigne encore Python 2 : utiliser `python3`. Extraire le ZIP en conservant le dossier `onvif_streams/` à côté du lanceur.

```bash
python3 onvif_streams_v1.11.1.py --help
python3 onvif_streams_v1.11.1.py --version
python3 test_onvif_streams_v1.11.1.py
```

Ou :

```bash
python3 -m onvif_streams --help
```

## Interprétation

- `PASS` indique que le contrôle exécuté a réussi ; il ne signifie pas que toutes les fonctions associées ont été éprouvées en conditions réelles.
- `ANNOUNCED` signifie que la caméra déclare une capacité, sans validation fonctionnelle.
- Les conseils HTML orientent le diagnostic, mais toute modification doit être vérifiée et décidée par l'administrateur.
- Un DESCRIBE/SDP réussi ne prouve pas le décodage RTP prolongé, la stabilité ni la qualité réelle de l'image.
- Les tests de détection nécessitent de provoquer les scènes réelles pendant la fenêtre d'écoute.
- Le mouvement PTZ est possible uniquement avec `--test-ptz-active` et confirmation explicite.

## Sécurité

- Éviter de placer les mots de passe dans la ligne de commande (invite interactive ou variable `ONVIF_PASSWORD`).
- Ne pas publier les sorties JSON/HTML d'une vraie caméra : elles contiennent notamment numéro de série, adresses MAC, adresses IP internes et nom du compte.
- Au plus 3 refus d'authentification par caméra, puis arrêt, pour ne pas verrouiller le compte.
- `--show-secrets` désactive le masquage dans les sorties classiques ; ne pas partager ces sorties.
- Le rapport HTML applique son propre masquage des secrets.
- Le mode `--debug` peut afficher des échanges contenant des données sensibles.

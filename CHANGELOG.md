# Changelog — onvif_streams

## 1.12.0

### Nouveautés

- Les fichiers ne portent plus la version dans leur nom : `onvif_streams.py`, `test_onvif_streams.py`, `README.md`, `CHANGELOG.md`. La version reste disponible via `--version`. **Si des scripts ou tâches cron appellent `onvif_streams_v1.11.1.py`, il faut mettre à jour le nom.**
- `--test-motion` : valide un abonnement aux événements par PullPoint (`CreatePullPointSubscription`, `PullMessages`, `SetSynchronizationPoint`, `Renew`, `Unsubscribe`) et indique si un événement de mouvement a été observé pendant `--detection-window` (20 s par défaut).
- `--test-push` : valide l'abonnement par notification (`Subscribe` avec une URL de rappel locale). L'écouteur temporaire n'accepte que les requêtes provenant de l'adresse de la caméra ; options `--callback-host` et `--callback-port` pour NAT/Docker.
- `--event-topic TOPIC` (répétable) : impose le topic ONVIF, sans préfixe, par exemple `RuleEngine/CellMotionDetector/Motion`.
- Le texte, le JSON et le rapport HTML contiennent un guide « Comment s'abonner aux événements de cette caméra » (URL du service Events, topics, étapes, URL de rappel).

### Corrections

- L'inventaire des topics d'événements renvoyait 0 résultat sur les caméras réelles (les feuilles ne portent que des attributs) ; corrigé.
- `Unsubscribe` était envoyé dans un mauvais espace de noms ; il utilise désormais WS-BaseNotification et les actions SOAP officielles (`Subscribe`, `Renew`, `Unsubscribe`, `SetSynchronizationPoint`).

### Limites

- `--test-motion` et `--test-push` ne font pas partie de `--test-all` (le second ouvre un port d'écoute local).
- Fonctions validées sur caméras simulées et tests unitaires (Python 3.8 à 3.13), pas encore sur matériel réel.

## 1.11.1

## Sécurité

- `--scan -u … --format json` n'écrit plus l'URI RTSP en clair (`rtsp_uri_raw`) : sur les caméras qui placent leurs identifiants dans le chemin de l'URI, le mot de passe apparaissait dans la sortie JSON même sans `--show-secrets`.
- Protection anti-verrouillage étendue à la collecte d'une seule caméra : au plus 3 refus d'authentification, puis arrêt avec un message explicite (auparavant jusqu'à 15 requêtes refusées pour un mauvais mot de passe). Un refus de droits après une connexion réussie n'est pas compté.
- Le mot de passe ne figure plus dans aucune sortie du scan ; les URI en clair restent en mémoire uniquement pendant une campagne de tests.

## Corrections

- Compatibilité Python 3.8 à 3.13 : `rendering.py` utilisait des guillemets imbriqués dans des f-strings (valides seulement à partir de Python 3.12), ce qui faisait échouer le programme à l'import sur 3.8–3.11 alors que le README annonce 3.8+.
- Authentification Digest RTSP : le champ `uri` contient désormais le Request-URI absolu (RFC 2617 §3.2.2) ; un serveur conforme refusait la réponse calculée sur le seul chemin.
- Test audio : il sondait l'URI RTSP masquée (`password=***`) et échouait sur les caméras à identifiants dans l'URI ; il utilise l'URI en mémoire et ne sonde qu'une fois chaque URI distincte (Media1/Media2).
- `--scan` : une erreur (par exemple HTTP 404) pendant la collecte détaillée d'une caméra n'interrompt plus tout le scan ; la caméra est signalée `collecte interrompue` avec le message d'erreur.
- Collecte normale : un HTTP 404 affiche le message d'aide sur le port `-p` au lieu d'une trace Python ; les erreurs `OnvifError`/`ValueError` et Ctrl-C sont aussi traitées proprement.
- `--https` sans `-p` vise le port 443 (et non plus 80).
- `--set-ip` : la requête `SetNetworkInterfaces` suit le schéma ONVIF `IPv4NetworkInterfaceSetConfiguration` (`Enabled`, `Manual`, `DHCP`) ; l'élément `<Config>` utilisé avant n'existe qu'en lecture.
- `--factory-reset` sans terminal (entrée fermée) est annulé au lieu de lever une exception.
- `GetSystemDateAndTime` incomplet : erreur claire au lieu d'un `TypeError`.
- `--scan` combiné à des tests fonctionnels est refusé (les tests ne s'appliquent qu'à une caméra).
- Le User-Agent RTSP reprend le numéro de version réel.

## Qualité et dépôt

- Remplacement des `from .common import *` par des imports explicites dans tous les modules (plus aucun nom indéfini selon ruff) ; suppression des imports inutiles.
- Numéro de version défini à un seul endroit (`common.__version__`).
- Les 28 fichiers `__pycache__/*.pyc` suivis par Git sont retirés ; ajout d'un `.gitignore`.
- Validation des noms d'hôte/DNS factorisée, code mort supprimé.
- Contexte TLS des sondes HTTP du scan créé une seule fois.
- Ajout de tests de non-régression (26 tests au total) et d'un workflow GitHub Actions exécutant la suite sous Python 3.8 à 3.13.

## Validation

- 26 tests unitaires passés sous Python 3.8, 3.10, 3.11, 3.12 et 3.13.
- Sorties texte, JSON, Frigate (avec et sans `--show-secrets`) et `--config-list` identiques à la 1.11.0 sur des caméras simulées.
- Aucun test sur matériel réel : les défauts ont été reproduits puis corrigés sur des caméras simulées en loopback.

## 1.11.0 (précédente)

### Rapport HTML enrichi

- Ajout en fin de rapport d'une synthèse des capacités sous forme de tableau, regroupée par famille : vidéo/RTSP, audio, événements, détection, PTZ, imagerie et réseau.
- Chaque ligne indique l'évaluation, le nombre de contrôles et le détail des résultats exécutés.
- Ajout de conseils d'utilisation et de pistes de correction de configuration, générés conditionnellement à partir des résultats observés.
- Les conseils distinguent explicitement les capacités simplement déclarées des fonctions réellement accessibles ou validées.
- Les recommandations sont prudentes : aucune configuration de la caméra n'est modifiée automatiquement.
- Conservation du rapport autonome, du masquage des secrets et de l'écriture atomique.

### Validation

- Tests unitaires de rendu HTML, regroupement des capacités, recommandations et distinction des niveaux de preuve.
- Compilation Python et vérification de l'archive complète.
- Aucun test matériel sur caméra réelle effectué dans cette livraison.

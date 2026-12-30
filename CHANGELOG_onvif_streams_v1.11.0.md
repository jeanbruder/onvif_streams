# Changelog — onvif_streams 1.11.0

## Rapport HTML enrichi

- Ajout en fin de rapport d'une synthèse des capacités sous forme de tableau, regroupée par famille : vidéo/RTSP, audio, événements, détection, PTZ, imagerie et réseau.
- Chaque ligne indique l'évaluation, le nombre de contrôles et le détail des résultats exécutés.
- Ajout de conseils d'utilisation et de pistes de correction de configuration, générés conditionnellement à partir des résultats observés.
- Les conseils distinguent explicitement les capacités simplement déclarées des fonctions réellement accessibles ou validées.
- Les recommandations sont prudentes : aucune configuration de la caméra n'est modifiée automatiquement.
- Conservation du rapport autonome, du masquage des secrets et de l'écriture atomique.

## Validation

- Tests unitaires de rendu HTML, regroupement des capacités, recommandations et distinction des niveaux de preuve.
- Compilation Python et vérification de l'archive complète.
- Aucun test matériel sur caméra réelle effectué dans cette livraison.

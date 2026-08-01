# 🛰️ WebRecon — v1.0.0

**WebRecon** est un outil de reconnaissance web & réseau conçu pour Android — pensé pour les testeurs d'intrusion, chercheurs en sécurité et audits autorisés. Petit, rapide, sans serveur : tout tourne sur l'appareil, grâce à un noyau **Rust cross-compilé** embarqué dans l'APK.

> **Version :** 1.0.0 (build 1) — « Release Launch »
> **By Niaina** · bug bounty tester · Intigriti

---

## ✨ Nouveautés de cette version

### 🌐 Reconnaissance web
- **Scan complet d'une cible** (domaine ou IP) : résolution DNS, en-têtes HTTP/HTTPS, bannières de serveur, ports ouverts, informations ASN / géolocalisation.
- **Résultats structurés** avec onglets : résumé, ports, HTTP, DNS, ASN.
- **Export JSON & CSV** via le partage Android (share sheet).
- **Historique des scans** conservé en local (Room) — retrouvez et réouvrez n'importe quel scan précédent.

### 📡 Scan réseau local (LAN)
- **Détection automatique du sous-réseau** Wi-Fi courant → le champ CIDR se pré-remplit tout seul.
- **Scan manuel** d'une plage CIDR arbitraire (ex. `192.168.1.0/28`) pour les réseaux d'entreprise via Wi-Fi/VPN.
- **Découverte d'hôtes** par sweep TCP (ports 22, 53, 80, 443, 445, 3389, 8080), ~30 ports communs détaillés.
- **Bannières capturées** pour chaque service ouvert + identification du type d'appareil : *Windows, Linux/Unix, routeur, imprimante, caméra IP, Apple…*.
- **MAC + fabricant** (base OUI) et nom d'hôte via reverse-DNS lorsque disponibles.
- **Détection de vulnérabilités** : base embarquée de signatures (OpenSSH, vsFTPd, ProFTPD, Apache, nginx…) → chips CVE colorées par sévérité (high / medium / low).

### ⚙️ Paramètres (nouveau)
- **Thème** : sombre / clair / auto (suit le système) — changement appliqué instantanément et **persistant** entre les lancements.
- **User-Agent** personnalisé appliqué aux scans web.
- **Override DNS** (ex. `1.1.1.1, 8.8.8.8`) utilisé pour la résolution.
- **Max hôtes LAN** : borne le nombre d'IP sondées par un scan large.

### 🔧 Mode root (avancé)
- Lecture de la table ARP avec **fallback root** (`su`) — plein accès au cache ARP sur appareils rootés (lecture directe sinon, selon les restrictions SELinux).

---

## 🚀 Performances
- **APK ultra-léger : 4,8 Mo** (R8 minification + shrink des ressources, noyau Rust `arm64-v8a`).
- **Installation : ~11 Mo** seulement sur l'appareil.
- Scan `/24` complet en **~5 s** sur un réseau local typique (timeouts adaptatifs, parallélisme 256).

## 🎨 Interface
- **Material 3**, design responsive (téléphone → tablette/écrans larges).
- Écrans dédiés : **Web Recon** et **Network Recon**, navigation fluide.
- Retour visuel de progression du scan (étapes affichées en temps réel).

---

## 📋 Notes & usage responsable
- WebRecon est un **outil de test légitime**. Utilisez-le uniquement sur des réseaux et systèmes **que vous êtes autorisé à tester** (engagements bug bounty, audits, périmètre client).
- Sur Android 11+, le cache ARP peut être restreint par l'isolation réseau : la découverte repose alors sur le sweep TCP, la MAC peut être absente.
- La base de vulnérabilités est volontairement compacte et extensible (facile à enrichir).

---

**WebRecon v1.0.0** — fait avec ❤️ et Rust 🦀 — **by Niaina** 🇲🇬

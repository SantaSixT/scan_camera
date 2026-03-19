# 🕵️‍♂️ Network Cam Scanner (OpSec Edition)

Un outil d'audit réseau de reconnaissance active, conçu en Python, pour détecter la présence de caméras IP et d'équipements IoT sur un réseau local (LAN). Idéal pour vérifier la confidentialité d'un environnement (domicile, laboratoire de test).

## 🛡️ Fonctionnalités (Features)

* **Découverte Furtive (Couche 2) :** Utilisation de requêtes ARP (`scapy`) pour lister les hôtes physiques, contournant ainsi les pare-feux locaux des machines.
* **Résolution MAC OUI Hors-Ligne :** Identification des constructeurs (Hikvision, Dahua, etc.) via une base de données locale (`dictionnairedb.py`), garantissant une sécurité opérationnelle (OpSec) totale (aucune fuite de métadonnées vers des API tierces).
* **Banner Grabbing Sécurisé :** Interrogation des ports web (80, 8080) avec protection anti-tarpit (limitation de lecture de la mémoire tampon) pour identifier les serveurs IoT embarqués.
* **Export Sécurisé :** Génération de rapports CSV avec désinfection automatique des données (prévention contre les attaques par CSV Injection).
* **Empreinte Réseau Faible :** Exécution monothread (Low and Slow) pour minimiser les risques de déclenchement des IDS/IPS.

## ⚠️ Avertissement Légal (Disclaimer)

Cet outil a été développé **exclusivement à des fins éducatives et d'audit personnel**. 
Il est strictement interdit de scanner un réseau informatique sans l'autorisation explicite de son propriétaire (Code Pénal). L'utilisation de cet outil sur un réseau public ou locatif (ex: hôtel, Airbnb) sans accord écrit peut être considérée comme une tentative d'intrusion. L'auteur décline toute responsabilité quant à l'utilisation malveillante de ce script.

## ⚙️ Prérequis

* Python 3.8+
* Privilèges d'Administrateur / Root (Requis pour l'envoi de trames ARP brutes)

## 🚀 Installation & Utilisation

1.  **Cloner ou télécharger le projet :**
    Assurez-vous d'avoir les fichiers `scan_camera.py` et `dictionnairedb.py` dans le même dossier.

2.  **Installer les dépendances :**
    Il est recommandé d'utiliser un environnement virtuel.
    ```bash
    pip install scapy
    ```

3.  **Lancer le scan :**
    Les privilèges root sont obligatoires pour la manipulation réseau de bas niveau.
    * **Sous Linux/macOS :**
        ```bash
        sudo python3 scan_camera.py
        ```
    * **Sous Windows :**
        Ouvrez votre terminal (PowerShell ou Invite de commandes) en tant qu'Administrateur, puis exécutez le script normalement.

4.  **Saisir la cible :**
    Entrez la plage réseau au format CIDR lorsque le script vous le demande (ex: `192.168.1.0/24`).

## 📁 Architecture du Projet

* `scan_camera.py` : Le moteur principal de scan réseau.
* `dictionnairedb.py` : La base de signatures hors-ligne (Constructeurs, Identifiants par défaut, Bannières HTTP).
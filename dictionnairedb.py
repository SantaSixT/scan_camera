"""
Base de données hors-ligne des adresses MAC (OUI).
Séparer les données du moteur permet des mises à jour sans risque de casser le code.
"""

CAMERA_VENDORS = {
    "ac:cc:8e": "Hikvision",
    "44:01:bb": "Hikvision",
    "8c:e7:48": "Hikvision",
    "38:af:29": "Dahua",
    "e0:50:8b": "Dahua",
    "00:40:8c": "Axis Communications",
    "00:62:6e": "Foscam",
    "00:12:15": "D-Link (Potentielle Caméra)",
    "9c:8e:cd": "Ubiquiti (Unifi Video)",
    "b0:c5:54": "D-Link",
    "40:5d:82": "Arlo (Netgear)",
    "00:1a:8c": "Aventail / SonicWall"
}

# Signatures HTTP spécifiques aux caméras IP et systèmes IoT
CAMERA_BANNERS = [
    "GoAhead-Webs",
    "uc-httpd",
    "Hikvision-Webs",
    "App-webs",
    "Dahua",
    "lighttpd", # Souvent utilisé par l'IoT
    "IP Camera",
    "netcam"
]


"""
Ajout à dictionnairedb.py
Base de données des identifiants par défaut (Default Credentials) pour l'IoT.
À UTILISER UNIQUEMENT SUR DES ÉQUIPEMENTS VOUS APPARTENANT.
"""

CAMERA_DEFAULT_CREDS = {
    "Hikvision": [
        ("admin", "12345"),
        ("admin", "123456"),
        ("admin", "admin"),
        ("admin", "12345aA") # Requis sur certains firmwares plus récents
    ],
    "Dahua": [
        ("admin", "admin"),
        ("888888", "888888"), # Compte local Dahua par défaut
        ("666666", "666666"),
        ("admin", "123456")
    ],
    "Axis Communications": [
        ("root", "pass"),
        ("root", "root"),
        ("admin", "admin")
    ],
    "Foscam": [
        ("admin", ""), # Mot de passe vide très fréquent sur les vieux modèles
        ("admin", "admin")
    ],
    "Ubiquiti (Unifi Video)": [
        ("ubnt", "ubnt"),
        ("root", "ubnt")
    ],
    "Generique / Autre": [
        ("admin", "password"),
        ("admin", "1234"),
        ("root", "12345"),
        ("root", "admin"),
        ("supervisor", "supervisor")
    ]
}

# Une liste aplatie (Flat list) si on veut faire un Brute Force aveugle
ALL_DEFAULT_CREDS = [cred for cred_list in CAMERA_DEFAULT_CREDS.values() for cred in cred_list]
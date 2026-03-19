import subprocess
import random
import re
import sys

def generate_random_mac():
    """Génère une adresse MAC aléatoire locale et unicast."""
    # Le premier octet doit se terminer par 2, 6, A ou E pour indiquer
    # qu'il s'agit d'une adresse MAC administrée localement (LAA)
    first_byte = random.choice(["02", "06", "0a", "0e"])
    mac = [first_byte] + [f"{random.randint(0, 255):02x}" for _ in range(5)]
    return ":".join(mac)

def validate_interface(interface: str) -> bool:
    """Valide le nom de l'interface pour éviter les injections de commandes."""
    # N'autorise que les lettres et les chiffres (ex: wlan0, eth0, en0)
    return re.match(r"^[a-zA-Z0-9]+$", interface) is not None

def change_mac_linux(interface: str, new_mac: str):
    """Change l'adresse MAC sous Linux (nécessite ifconfig ou ip)."""
    print(f"[*] Désactivation de l'interface {interface}...")
    subprocess.run(["ip", "link", "set", "dev", interface, "down"], check=True)
    
    print(f"[*] Changement de l'adresse MAC vers {new_mac}...")
    subprocess.run(["ip", "link", "set", "dev", interface, "address", new_mac], check=True)
    
    print(f"[*] Réactivation de l'interface {interface}...")
    subprocess.run(["ip", "link", "set", "dev", interface, "up"], check=True)

def main():
    if sys.platform == "win32":
        print("[!] Ce script est conçu pour les environnements de type Unix (Linux).")
        print("Pour Windows, modifiez l'adresse MAC via le Gestionnaire de Périphériques.")
        sys.exit(1)

    interface = input("Entrez l'interface réseau à anonymiser (ex: wlan0, eth0) : ")
    
    if not validate_interface(interface):
        print("[!] Erreur : Nom d'interface invalide. Opération annulée par sécurité.")
        sys.exit(1)

    new_mac = generate_random_mac()
    
    try:
        change_mac_linux(interface, new_mac)
        print(f"[+] Succès : Votre véritable identité matérielle est maintenant masquée.")
        print(f"[+] Nouvelle adresse MAC temporaire : {new_mac}")
    except subprocess.CalledProcessError:
        print("[!] Erreur : Impossible de modifier l'adresse MAC.")
        print("Avez-vous oublié de lancer le script avec 'sudo' (privilèges root) ?")

if __name__ == "__main__":
    main()
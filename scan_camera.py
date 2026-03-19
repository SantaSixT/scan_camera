from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp
import socket
import ipaddress
import sys
from typing import List, Dict, Any
import csv
from datetime import datetime

# Import de la base de données et des signatures HTTP
from dictionnairedb import CAMERA_VENDORS, CAMERA_BANNERS

TARGET_PORTS = [80, 554, 8000, 8080, 8999]
TIMEOUT = 0.5 

def validate_target(ip_range: str) -> bool:
    """Valide que la chaîne fournie est bien une plage CIDR IPv4 valide."""
    try:
        ipaddress.IPv4Network(ip_range, strict=False)
        return True
    except ValueError:
        return False

def get_vendor(mac_address: str) -> str:
    """Extrait l'OUI de l'adresse MAC et cherche le constructeur."""
    oui = mac_address.lower()[:8]
    return CAMERA_VENDORS.get(oui, "Inconnu / Autre")

def sanitize_csv_field(field: str) -> str:
    """Désinfecte les champs pour empêcher la vulnérabilité CSV Injection."""
    if not field:
        return ""
    field = str(field)
    if field.startswith(('=', '+', '-', '@', '\t', '\r')):
        return "'" + field
    return field

def export_to_csv(devices_data: list):
    """Exporte les résultats du scan dans un fichier CSV de manière sécurisée."""
    if not devices_data:
        print("[!] Aucun appareil à exporter.")
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"audit_reseau_{timestamp}.csv"
    headers = ["IP", "Adresse MAC", "Constructeur", "Ports Ouverts", "Bannières HTTP", "Statut"]

    try:
        with open(filename, mode='w', newline='', encoding='utf-8') as file:
            writer = csv.writer(file, delimiter=';')
            writer.writerow(headers)
            
            for row in devices_data:
                safe_row = [sanitize_csv_field(col) for col in row]
                writer.writerow(safe_row)
                
        print(f"[*] Rapport sauvegardé avec succès sous : {filename}")
    except PermissionError:
        print(f"[!] Erreur : Permission refusée pour écrire {filename}.")
    except Exception as e:
        print(f"[!] Erreur lors de l'exportation : {e}")

def grab_banner(ip: str, port: int) -> str:
    """Capture sécurisée de la bannière du service avec prévention anti-tarpit."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((ip, port))
            
            # Si c'est un port web probable, on initie le dialogue HTTP
            if port in [80, 8000, 8080]:
                request = f"GET / HTTP/1.1\r\nHost: {ip}\r\n\r\n"
                sock.sendall(request.encode('utf-8'))
            
            # SECURITÉ : On ne lit que les 1024 premiers octets !
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            return banner
    except Exception:
        return ""

def scan_network_arp(ip_range: str) -> List[Dict[str, Any]]:
    """Découverte des hôtes actifs via requêtes ARP."""
    print(f"[*] Lancement du scan ARP sur {ip_range}...")
    
    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    
    answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]
    
    clients = []
    for element in answered_list:
        client_dict = {
            "ip": element[1].psrc, 
            "mac": element[1].hwsrc,
            "vendor": get_vendor(element[1].hwsrc)
        }
        clients.append(client_dict)
    
    return clients

def main():
    target_network = input("Entrez la plage réseau à scanner (ex: 192.168.1.0/24) : ")
    
    if not validate_target(target_network):
        print("[!] Erreur : Le format du réseau est invalide. Utilisez la notation CIDR.")
        sys.exit(1)

    devices = scan_network_arp(target_network)
    
    print(f"[*] {len(devices)} appareil(s) trouvé(s). Analyse avancée en cours...")
    print("-" * 90)
    
    export_data = []

    for device in devices:
        open_ports = []
        detected_banners = []
        suspicious = False

        # Scan des ports et analyse des bannières
        for port in TARGET_PORTS:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(TIMEOUT)
                if sock.connect_ex((device['ip'], port)) == 0:
                    open_ports.append(port)
                    
                    banner = grab_banner(device['ip'], port)
                    for signature in CAMERA_BANNERS:
                        if signature.lower() in banner.lower():
                            detected_banners.append(signature)
                            suspicious = True
        
        # Logique de détection croisée
        if 554 in open_ports or 8999 in open_ports or device['vendor'] != "Inconnu / Autre" or suspicious:
            status = "⚠️ POSSIBLE CAMÉRA"
        else:
            status = "Hôte standard"
            
        banner_info = f" | HTTP: {', '.join(detected_banners)}" if detected_banners else ""
        
        # Affichage console
        print(f"IP: {device['ip']:<15} MAC: {device['mac']:<18} Marque: {device['vendor']:<15} Ports: {str(open_ports):<10} -> {status}{banner_info}")
        
        # Préparation des données pour l'export CSV
        export_data.append([
            device['ip'], 
            device['mac'], 
            device['vendor'], 
            str(open_ports), 
            ", ".join(detected_banners), 
            status
        ])

    # Exportation conditionnelle
    if export_data:
        print("-" * 90)
        choix = input("Voulez-vous exporter ce rapport en CSV ? (O/N) : ")
        if choix.lower() == 'o':
            export_to_csv(export_data)

if __name__ == "__main__":
    main()
import nmap
import sys
import re
import whois
import dns.resolver
import requests
from intelxapi import intelx
import os
from dotenv import load_dotenv

# Helper fuction
def print_header(title):
    print(f"\n{'='*42}")
    print(f" {title.upper()}")
    print(f"{'='*42}")

# Constantes
EMAIL_REGEX = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"


# Funciones principales
def get_domain_input():
    """Obtiene el dominio del usuario (argumento o input) y pide confirmación."""
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = input("Introduzca el nombre de dominio: ")

    # Sanitizar el dominio: eliminar http(s):// y la barra final si la hay
    domain = re.sub(r'^https?://', '', domain).rstrip('/')

    print(f"El dominio introducido es: {domain}")
    
    continuar = input("¿Desea continuar? (S/n): ").lower().strip()
    if continuar not in ['s', 'si', 'y', 'yes', '']:
        print("Operación cancelada.")
        sys.exit(1)
        
    print("Continuando con la operación...")
    return domain

def get_whois_info(domain):
    """Obtiene WHOIS, lo guarda en un archivo y extrae correos."""
    print_header("WHOIS")
    emails = set()
    try:
        w = whois.whois(domain)
        whois_info = str(w)
        
        # Guardar en archivo
        filename = f"whois_{domain}.txt"
        with open(filename, "w", encoding="utf-8") as f:
            f.write(whois_info)
        print(f"Registro WHOIS guardado en: {filename}\n")
        
        # Extraer correos
        emails = set(re.findall(EMAIL_REGEX, whois_info))
        
        if not emails:
            print("No se encontraron direcciones de correo en el registro WHOIS.")
        else:
            print(f"Correos encontrados en WHOIS ({len(emails)}):")
            for email in emails:
                print(f"  - {email}")
        
    except Exception as e:
        print(f"Error al obtener WHOIS: {e}")
        
    return emails
def get_dns_info(domain):
    """Obtiene NS, MX y la dirección IP (Registro A)."""
    print_header("INFORMACIÓN DNS")
    ip_address = None

    try:
        print("Servidores NS (Name Servers):")
        ns_servers = dns.resolver.resolve(domain, 'NS')
        for ns in ns_servers:
            print(f"  - {ns.target}")
    except Exception as e:
        print(f"  No se encontraron servidores NS: {e}")

    try:
        print("\nServidores MX (Mail Exchange):")
        mx_servers = dns.resolver.resolve(domain, 'MX')
        for mx in sorted(mx_servers, key=lambda r: r.preference):
            print(f"  - {mx.exchange} (Preferencia: {mx.preference})")
    except Exception as e:
        print(f"  No se encontraron servidores MX: {e}")

    try:
        print("\nDirección IP del dominio (Registro A):")
        a_records = dns.resolver.resolve(domain, 'A')
        ip_address = a_records[0].to_text()
        print(f"  - {ip_address}")
    except Exception as e:
        print(f"  No se pudo resolver la dirección IP del dominio: {e}")
        
    return ip_address
# --- Ejecución Principal ---
def main():
    try:
        domain = get_domain_input()
        
        # 1. WHOIS y Correos
        emails = get_whois_info(domain)
        
        # 2. Comprobación de filtraciones (hacer)
        leaks_found = check_leaks(emails)
        
        # 3. DNS (NS, MX, IP)
        ip_address = get_dns_info(domain)
        
        # 4. Estado y Puertos
        active, open_ports = check_status_and_ports(domain, ip_address)
    except KeyboardInterrupt:
        print("\n\nOperación interrumpida por el usuario. Saliendo.")
        sys.exit(1)
    except Exception as e:
        print(f"\nHa ocurrido un error inesperado: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
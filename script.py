import nmap
import sys
import re
import whois
import dns.resolver
import requests
from intelxapi import intelx
import os
import json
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
        w = whois.whois(domain, executable_opts=['-H'])
        whois_info = str(w)
        whois_info_raw = w.text
        
        # Guardar en archivo el diccionario devuelto
        filename = f"whois_{domain}.txt"
        with open(filename, "w", encoding="utf-8") as f:
            f.write(whois_info)
        print(f"Registro WHOIS guardado en: {filename}\n")
        
        # Guardar en archivo (formato raw)
        raw_filename = f"whois_{domain}_raw.txt"
        with open(raw_filename, "w", encoding="utf-8") as f:
            f.write(whois_info_raw)
        print(f"Registro WHOIS (raw) guardado en: {raw_filename}\n")

        print_whois_info(w)
        
        # Extraer correos
        emails = set(re.findall(EMAIL_REGEX, whois_info))
        
        if not emails:
            print("No se encontraron direcciones de correo en el registro WHOIS.")
        else:
            abuse_emails = set()
            for line in whois_info_raw.splitlines():
                if 'abuse' in line.lower():
                    abuse_emails.update(re.findall(EMAIL_REGEX, line))
            
            normal_emails = emails - abuse_emails

            if abuse_emails:
                print(f"Correos de abuso encontrados en WHOIS ({len(abuse_emails)}):")
                for email in abuse_emails:
                    print(f"  - {email}")
            else:
                print("No se encontraron correos de abuso en el registro WHOIS.")

            if normal_emails:
                print(f"Correos normales encontrados en WHOIS ({len(normal_emails)}):")
                for email in normal_emails:
                    print(f"  - {email}")
            else:
                print("No se encontraron correos normales en el registro WHOIS.")
    except Exception as e:
        print(f"Error : {e}")

    return emails, normal_emails


def print_whois_info(whois_info):
    """Imprime la información WHOIS de forma legible."""
    print_type = input("Desea imprimir la información WHOIS? (S/d=detallada/r=raw/n): ").lower().strip()
    
    if print_type == 'n':
        print("Información WHOIS omitida.")
        return
    elif print_type == 'd':
        print("\nInformación WHOIS detallada:")
        print(whois_info)
    elif print_type == 'r':
        print("\nInformación WHOIS (raw):")
        print(whois_info.raw)
    else:  # 's', 'si', 'y', 'yes', '' o cualquier otro valor por defecto
        print("\nInformación WHOIS resumida:")
        # Extraer campos clave del whois_info
        key_fields = ["emails", "domain_name", "name_servers", "creation_date", "expiration_date", "status", "registrar", "org", "name"]
        for field in key_fields:
            value = getattr(whois_info, field, None)
            if value:
                print(f"  {field.replace('_', ' ').title()}: {value}")



def check_leaks(emails):
    """Comprueba los correos en Intelligence X. Devuelve True si se encontraron filtraciones."""
    print_header("COMPROBACIÓN DE FILTRACIONES (Intelligence X)")
    api_key = os.getenv('INTELX_KEY')
    if not api_key:
        print("ADVERTENCIA: La variable de entorno 'INTELX_KEY' no está configurada.")
        print("Se omite la comprobación de filtraciones.")
        return False

    emails = list(emails or [])
    if not emails:
        print("No hay correos para comprobar filtraciones.")
        return False

    try:
        intelx_api = intelx(api_key)
        intelx_api.API_ROOT = 'https://free.intelx.io'
    except Exception as e:
        print(f"Error al inicializar el cliente de Intelligence X: {e}")
        return False

    leaks_found = False
    for email in emails:
        print(f"\n--- Buscando filtraciones para: {email} ---")
        try:
            results = intelx_api.search(email, timeout=30) or {}
        except Exception as e:
            print(f"  Error al buscar {email}: {e}")
            continue

        safe = email.replace('@', '_at_').replace('.', '_')
        raw_fname = f"raw_results_{safe}.json"
        try:
            with open(raw_fname, 'w', encoding='utf-8') as rf:
                json.dump(results, rf, ensure_ascii=False, indent=2)
            print(f"  Respuesta guardada en: {raw_fname}")
        except Exception as ef:
            print(f"  No se pudo guardar la respuesta: {ef}")

        records = results.get('records') or []
        if not records:
            print("  No se encontraron filtraciones para este correo.")
            continue

        print(f"  ¡Filtaciones encontradas! Se encontraron {len(results['records'])} registros.")
        leaks_found = True
        output_fname = f"leaks_{safe}.txt"
        try:
            with open(output_fname, 'w', encoding='utf-8') as of:
                for record in records:
                    of.write(f"Fuente: {record.get('bucket', 'N/A')}\n")
                    of.write(f"Nombre: {record.get('name', 'N/A')}\n")
                    of.write(f"Fecha: {record.get('date', 'N/A')}\n\n")
                    print(f"    - Fuente: {record.get('bucket', 'N/A')}")
                    print(f"      Nombre: {record.get('name', 'N/A')}")
                    print(f"      Fecha: {record.get('date', 'N/A')}")
            print(f"  Detalles de las filtraciones guardados en: {output_fname}")
        except Exception as ef:
            print(f"  No se pudo guardar los detalles de las filtraciones: {ef}")

    return leaks_found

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

def check_status_and_ports(domain, ip_address):
    """Comprueba si el dominio está activo y escanea puertos comunes."""
    print_header("COMPROBACIÓN DE ESTADO Y ESCANEO DE PUERTOS")
    active = False
    
    # 1. Comprobación de estado (HTTP/HTTPS)
    print("Comprobando si el dominio está activo (HTTP/HTTPS)...")
    try:
        # Intentar con HTTPS primero
        requests.get(f"https://{domain}", timeout=5, allow_redirects=True, headers={'User-Agent': 'Mozilla/5.0'})
        print(f"  El dominio {domain} está activo (responde HTTPS).")
        active = True
    except requests.RequestException:
        try:
            # Fallback a HTTP
            requests.get(f"http://{domain}", timeout=5, allow_redirects=True, headers={'User-Agent': 'Mozilla/5.0'})
            print(f"  El dominio {domain} está activo (responde HTTP).")
            active = True
        except requests.RequestException:
            print(f"  El dominio {domain} no responde a HTTP/HTTPS.")
            
    # 2. Escaneo de puertos con python-nmap
    if not ip_address:
        print("\nNo se tiene IP, omitiendo escaneo de puertos.")
        return active, []
        
    print(f"\nEscaneando los 10 puertos más comunes en {ip_address} con Nmap...")
    open_ports = []
    
    try:
        # Inicializar el escáner
        nm = nmap.PortScanner()
        
        # Verificar si se ejecuta como root
        is_root = os.geteuid() == 0 if hasattr(os, 'geteuid') else False
        
        if is_root:
            # Usar SYN scan si somos root
            print("  (Ejecutando con privilegios de root - usando SYN scan)")
            nm.scan(ip_address, arguments='-sS -T4 --top-ports 10')
        else:
            print("  (No se detectaron privilegios de root, se usará TCP Connect scan, ejecute con 'sudo' para un SYN SCAN)")
            # Usar TCP Connect scan (si no somos superusuario)
            nm.scan(ip_address, arguments='-sT -T4 --top-ports 10')

        # Analizar los resultados
        if ip_address in nm.all_hosts():
            host_info = nm[ip_address]
            if 'tcp' in host_info:
                for port, data in host_info['tcp'].items():
                    if data['state'] == 'open':
                        service = data.get('name', 'desconocido')
                        print(f"  - Puerto {port:<5} ABIERTO  ({service})")
                        open_ports.append(port)

            if input("¿Desea ver los puertos cerrados también? (S/n): ").lower().strip() not in ['n', 'no']:
                for port, data in host_info['tcp'].items():
                    if data['state'] == 'closed':
                        service = data.get('name', 'desconocido')
                        print(f"  - Puerto {port:<5} CERRADO ({service})")
            
            if not open_ports:
                print("No se encontraron puertos abiertos en los puertos comunes escaneados.")
        
    except Exception as e:
        print(f" Error al ejecutar el escaneo: {e}")
    
    return active, open_ports

def check_domain_leaks(domain):
    """Comprueba filtraciones relacionadas con el dominio en Intelligence X."""
    print_header("COMPROBACIÓN DE FILTRACIONES DEL DOMINIO (Intelligence X)")
    api_key = os.getenv('INTELX_KEY')
    if not api_key:
        print("ADVERTENCIA: La variable de entorno 'INTELX_KEY' no está configurada.")
        print("Se omite la comprobación de filtraciones del dominio.")
        return False
    try:
        intelx_api = intelx(api_key)
        intelx_api.API_ROOT = 'https://free.intelx.io'
    except Exception as e:
        print(f"Error al inicializar el cliente de Intelligence X: {e}")
        return False
    # Buscar menciones del dominio
    try:
        query = domain
        print(f"Buscando filtraciones relacionadas con el dominio: {domain}")
        results = intelx_api.search(query, timeout=30) or {}
    except Exception as e:
        print(f"  Error al buscar el dominio en Intelligence X: {e}")
        return False

    safe = domain.replace('@', '_at_').replace('.', '_')
    raw_fname = f"raw_results_domain_{safe}.json"
    try:
        with open(raw_fname, 'w', encoding='utf-8') as rf:
            json.dump(results, rf, ensure_ascii=False, indent=2)
        print(f"  Respuesta del dominio guardado en: {raw_fname}")
    except Exception as ef:
        print(f"  No se pudo guardar la respuesta: {ef}")

    records = results.get('records') or []
    if not records:
        print("  No se encontraron filtraciones relacionadas con el dominio.")
        return False

    print(f"  ¡Filtraciones del dominio encontradas! {len(records)} registros.")
    output_fname = f"leaks_domain_{safe}.txt"
    try:
        with open(output_fname, 'w', encoding='utf-8') as of:
            for record in records:
                of.write(f"Fuente: {record.get('bucket', 'N/A')}\n")
                of.write(f"Nombre: {record.get('name', 'N/A')}\n")
                of.write(f"Fecha: {record.get('date', 'N/A')}\n")
                print(f"    - Fuente: {record.get('bucket', 'N/A')}")
                print(f"      Nombre: {record.get('name', 'N/A')}")
                print(f"      Fecha: {record.get('date', 'N/A')}")
        print(f"  Detalles de las filtraciones del dominio guardados en: {output_fname}")
    except Exception as ef:
        print(f"  No se pudo guardar los detalles de las filtraciones del dominio: {ef}")

    return True


def print_summary(domain, ip, emails, leaks_found, open_ports, active, domain_leaks=False):
    """Imprime el resumen final."""
    print_header("RESUMEN FINAL")
    print(f"Dominio:       {domain}")
    print(f"IP:            {ip or 'N/A'}")
    print(f"Estado:       {'Activo' if active else 'Inactivo'}")
    print(f"Archivo WHOIS: whois_{domain}.txt, whois_{domain}_raw.txt")

    emails_list = list(emails or [])
    print(f"Correos encontrados en WHOIS: {len(emails_list)}")
    
    if emails_list:
        print("\nDetalles de correos:")
        for email in emails_list:
            safe_email = email.replace('@', '_at_').replace('.', '_')
            leak_file = f"leaks_{safe_email}.txt"
            status = "FILTRACIÓN " if os.path.exists(leak_file) else "SIN FILTRACIONES"
            print(f"  - {email}: {status}")
            if status == "FILTRACIÓN ":
                print(f"    Detalles en: {leak_file}")
                raw_file = f"raw_results_{safe_email}.json"
                if os.path.exists(raw_file):
                    print(f"    Raw JSON: {raw_file}")
    else:
        print("No se encontraron correos en WHOIS.")

    # Estado de filtraciones a nivel dominio
    domain_status = 'Sí' if domain_leaks else 'No'
    print(f"\nFiltraciones detectadas (por correos): {'Sí' if leaks_found else 'No'}")
    print(f"Filtraciones relacionadas con el dominio: {domain_status}")
    print(f"Puertos abiertos: {open_ports if open_ports else 'Ninguno'}")
    print("\nScript completado.")

# --- Ejecución Principal ---
def main():
    load_dotenv()
    try:
        domain = get_domain_input()
        
        # 1. WHOIS y Correos
        emails, normal_emails = get_whois_info(domain)
        
        # 2. Comprobación de filtraciones (hacer)
        leaks_found = check_leaks(normal_emails)
        
        # 3. DNS (NS, MX, IP)
        ip_address = get_dns_info(domain)
        
        # 4. Estado y Puertos
        active, open_ports = check_status_and_ports(domain, ip_address)

        # 5. Filtraciones del dominio
        domain_leaks = check_domain_leaks(domain)
        
        # 6. Resumen
        print_summary(domain, ip_address, emails, leaks_found, open_ports, active, domain_leaks)

    except KeyboardInterrupt:
        print("\n\nOperación interrumpida por el usuario. Saliendo.")
        sys.exit(1)
    except Exception as e:
        print(f"\nHa ocurrido un error inesperado: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
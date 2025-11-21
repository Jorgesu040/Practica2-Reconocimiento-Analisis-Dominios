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

def classify_emails(emails, whois_raw):
    """Clasifica correos en abuso y normales."""
    abuse_emails = set()
    for line in whois_raw.splitlines():
        if 'abuse' in line.lower():
            abuse_emails.update(re.findall(EMAIL_REGEX, line))
    return abuse_emails, emails - abuse_emails

def print_email_category(category_name, emails):
    """Imprime una categoría de correos."""
    if emails:
        print(f"{category_name} encontrados en WHOIS ({len(emails)}):")
        for email in emails:
            print(f"  - {email}")
    else:
        print(f"No se encontraron {category_name.lower()} en el registro WHOIS.")

def get_whois_info(domain, results_dir=None):
    """Obtiene WHOIS, lo guarda en un archivo y extrae correos."""
    print_header("WHOIS")
    emails = set()
    normal_emails = set()
    
    try:
        w = whois.whois(domain, executable_opts=['-H'])
        whois_info = str(w)
        whois_info_raw = w.text
        
        # Guardar archivos WHOIS en carpeta de resultados si se proporciona
        whois_path = results_dir if results_dir else '.'
        whois_file = os.path.join(whois_path, f"whois_{domain}.txt")
        whois_raw_file = os.path.join(whois_path, f"whois_{domain}_raw.txt")

        with open(whois_file, "w", encoding="utf-8") as f:
            f.write(whois_info)
        print(f"Registro WHOIS guardado en: {whois_file}\n")

        with open(whois_raw_file, "w", encoding="utf-8") as f:
            f.write(whois_info_raw)
        print(f"Registro WHOIS (raw) guardado en: {whois_raw_file}\n")

        print_whois_info(w)
        
        # Extraer y clasificar correos
        emails = set(re.findall(EMAIL_REGEX, whois_info))
        
        if not emails:
            print("No se encontraron direcciones de correo en el registro WHOIS.")
        else:
            abuse_emails, normal_emails = classify_emails(emails, whois_info_raw)
            print_email_category("Correos de abuso", abuse_emails)
            print_email_category("Correos normales", normal_emails)
    except Exception as e:
        print(f"Error: {e}")

    return emails, normal_emails


def print_whois_info(whois_info):
    """Imprime la información WHOIS de forma legible."""
    print_type = input("Desea imprimir la información WHOIS? (S/d=detallada/r=raw/n): ").lower().strip()
    
    actions = {
        'n': lambda: print("Información WHOIS omitida."),
        'd': lambda: print(f"\nInformación WHOIS detallada:\n{whois_info}"),
        'r': lambda: print(f"\nInformación WHOIS (raw):\n{whois_info.text}")
    }
    
    if print_type in actions:
        actions[print_type]()
    else:  # Por defecto: resumen
        print("\nInformación WHOIS resumida:")
        key_fields = ["emails", "domain_name", "name_servers", "creation_date", 
                      "expiration_date", "status", "registrar", "org", "name"]
        for field in key_fields:
            value = getattr(whois_info, field, None)
            if value:
                print(f"  {field.replace('_', ' ').title()}: {value}")



def save_json(data, filename):
    """Guarda datos en formato JSON."""
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def sanitize_identifier(text):
    """Sanitiza texto para usar como nombre de archivo."""
    return text.replace('@', '_at_').replace('.', '_')

def get_results_dir(domain):
    """Crea y devuelve el directorio donde se guardarán los resultados del dominio."""
    dir_name = domain.replace('.', '_')
    os.makedirs(dir_name, exist_ok=True)
    return dir_name

def save_leak_records(records, filename, print_limit=10):
    """Guarda registros de filtraciones en archivo de texto.
    Escribe todos los registros en el archivo, pero solo imprime los primeros `print_limit` en consola.
    """
    with open(filename, 'w', encoding='utf-8') as f:
        for record in records:
            f.write(f"Fuente: {record.get('bucket', 'N/A')}\n")
            f.write(f"Nombre: {record.get('name', 'N/A')}\n")
            f.write(f"Fecha: {record.get('date', 'N/A')}\n\n")

    # Imprimir solo los primeros `print_limit` registros para no saturar la consola
    for record in records[:print_limit]:
        print(f"    - Fuente: {record.get('bucket', 'N/A')}")
        print(f"      Nombre: {record.get('name', 'N/A')}")
        print(f"      Fecha: {record.get('date', 'N/A')}")

def search_leaks_intelx(query, api_key, api_root, query_type="email", search_buckets=None, results_dir=None, print_limit=10):
    """Busca filtraciones en Intelligence X para una consulta dada.
    Guarda resultados en `results_dir` cuando se proporciona.
    """
    if search_buckets is None:
        search_buckets = []
    intelx_api = intelx(api_key)
    intelx_api.API_ROOT = api_root
    
    print(f"\n--- Buscando filtraciones para: {query} ---")
    results = intelx_api.search(query, timeout=30, maxresults=500, buckets=search_buckets) or {}
    
    safe = sanitize_identifier(query)
    prefix = "domain" if query_type == "domain" else ""
    raw_fname = f"raw_results_{prefix}_{safe}.json" if prefix else f"raw_results_{safe}.json"
    output_fname = f"leaks_{prefix}_{safe}.txt" if prefix else f"leaks_{safe}.txt"

    # Si se indica carpeta de resultados, prefix los nombres con la ruta
    if results_dir:
        raw_fname = os.path.join(results_dir, raw_fname)
        output_fname = os.path.join(results_dir, output_fname)

    save_json(results, raw_fname)
    print(f"  Respuesta guardada en: {raw_fname}")
    
    records = results.get('records', [])
    if not records:
        print(f"  No se encontraron filtraciones para este {query_type}.")
        return False
    
    print(f"  ¡Filtraciones encontradas! Se encontraron {len(records)} registros.")
    save_leak_records(records, output_fname, print_limit=print_limit)
    print(f"  Detalles de las filtraciones guardados en: {output_fname}")
    return True

def check_leaks(emails, api_key, api_root, results_dir=None):
    """Comprueba los correos en Intelligence X. Devuelve True si se encontraron filtraciones."""
    print_header("COMPROBACIÓN DE FILTRACIONES (Intelligence X)")
    
    emails = list(emails or [])
    if not emails:
        print("No hay correos para comprobar filtraciones.")
        return False

    leaks_found = False
    for email in emails:
        try:
            if search_leaks_intelx(email, api_key, api_root, "email",
                                   search_buckets=["leaks.public.general","leaks.logs","leaks.private.general", "darknet.i2p", "darknet.tor"],
                                   results_dir=results_dir,
                                   print_limit=10):
                leaks_found = True
        except Exception as e:
            print(f"  Error al buscar {email}: {e}")

    return leaks_found

def resolve_dns_record(domain, record_type, formatter=None):
    """Resuelve un registro DNS y lo imprime."""
    try:
        records = dns.resolver.resolve(domain, record_type)
        for record in records:
            output = formatter(record) if formatter else f"  - {record}"
            print(output)
        return records
    except Exception as e:
        print(f"  No se encontraron registros {record_type}: {e}")
        return None

def get_dns_info(domain):
    """Obtiene NS, MX y la dirección IP (Registro A)."""
    print_header("INFORMACIÓN DNS")
    
    print("Servidores NS (Name Servers):")
    resolve_dns_record(domain, 'NS', lambda ns: f"  - {ns.target}")
    
    print("\nServidores MX (Mail Exchange):")
    mx_records = resolve_dns_record(domain, 'MX', 
                                    lambda mx: f"  - {mx.exchange} (Preferencia: {mx.preference})")
    
    print("\nDirección IP del dominio (Registro A):")
    a_records = resolve_dns_record(domain, 'A', lambda a: f"  - {a.to_text()}")
    
    return a_records[0].to_text() if a_records else None

def check_domain_availability(domain):
    """Verifica si el dominio responde a HTTP/HTTPS."""
    for protocol in ['https', 'http']:
        try:
            requests.get(f"{protocol}://{domain}", timeout=5, allow_redirects=True, 
                        headers={'User-Agent': 'Mozilla/5.0'})
            print(f"  El dominio {domain} está activo (responde {protocol.upper()}).")
            return True
        except requests.RequestException:
            continue
    print(f"  El dominio {domain} no responde a HTTP/HTTPS.")
    return False

def check_status_and_ports(domain, ip_address):
    """Comprueba si el dominio está activo y escanea puertos comunes."""
    print_header("COMPROBACIÓN DE ESTADO Y ESCANEO DE PUERTOS")
    
    # 1. Comprobación de estado (HTTP/HTTPS)
    print("Comprobando si el dominio está activo (HTTP/HTTPS)...")
    active = check_domain_availability(domain)
            
    # 2. Escaneo de puertos con python-nmap
    if not ip_address:
        print("\nNo se tiene IP, omitiendo escaneo de puertos.")
        return active, []
        
    print(f"\nEscaneando los 10 puertos más comunes en {ip_address} con Nmap...")
    open_ports = []
    
    try:
        nm = nmap.PortScanner()
        is_root = hasattr(os, 'geteuid') and os.geteuid() == 0
        scan_type = '-sS' if is_root else '-sT'
        
        print(f"  ({'Usando SYN scan con privilegios root' if is_root else 'Usando TCP Connect scan, ejecute con sudo para SYN scan'})")
        nm.scan(ip_address, arguments=f'{scan_type} -T4 --top-ports 10')

        if ip_address in nm.all_hosts() and 'tcp' in nm[ip_address]:
            host_info = nm[ip_address]['tcp']
            
            # Mostrar puertos abiertos
            for port, data in host_info.items():
                if data['state'] == 'open':
                    print(f"  - Puerto {port:<5} ABIERTO  ({data.get('name', 'desconocido')})")
                    open_ports.append(port)

            # Mostrar puertos cerrados si el usuario lo solicita
            resp = input("¿Desea ver los puertos cerrados también? (s/N): ").lower().strip()
            if resp in ['s', 'si', 'y', 'yes']:
                for port, data in host_info.items():
                    if data['state'] == 'closed':
                        print(f"  - Puerto {port:<5} CERRADO ({data.get('name', 'desconocido')})")
            
            if not open_ports:
                print("No se encontraron puertos abiertos en los puertos comunes escaneados.")
    except Exception as e:
        print(f"Error al ejecutar el escaneo: {e}")
    
    return active, open_ports

def check_domain_leaks(domain, api_key, api_root, results_dir=None):
    """Comprueba filtraciones relacionadas con el dominio en Intelligence X."""
    print_header("COMPROBACIÓN DE FILTRACIONES DEL DOMINIO (Intelligence X)")
    
    try:
        return search_leaks_intelx(domain, api_key, api_root, "domain",
                                   search_buckets=["leaks.public.general","leaks.private.general"],
                                   results_dir=results_dir,
                                   print_limit=10)
    except Exception as e:
        print(f"  Error al buscar el dominio en Intelligence X: {e}")
        return False


def print_summary(domain, ip, emails, normal_emails, leaks_found, open_ports, active, domain_leaks=False, results_dir=None):
    """Imprime el resumen final."""
    print_header("RESUMEN FINAL")
    print(f"Dominio:       {domain}")
    print(f"IP:            {ip or 'N/A'}")
    print(f"Estado:        {'Activo' if active else 'Inactivo'}")
    whois_file = os.path.join(results_dir, f"whois_{domain}.txt") if results_dir else f"whois_{domain}.txt"
    whois_raw_file = os.path.join(results_dir, f"whois_{domain}_raw.txt") if results_dir else f"whois_{domain}_raw.txt"
    print(f"Archivo WHOIS: {whois_file}, {whois_raw_file}")

    emails_list = list(emails or [])
    print(f"Correos encontrados en WHOIS: {len(emails_list)}")
    
    if emails_list:
        print("\nDetalles de correos:")
        for email in emails_list:
            safe_email = sanitize_identifier(email)
            leak_file = os.path.join(results_dir, f"leaks_{safe_email}.txt") if results_dir else f"leaks_{safe_email}.txt"
            raw_file = os.path.join(results_dir, f"raw_results_{safe_email}.json") if results_dir else f"raw_results_{safe_email}.json"
            has_leak = os.path.exists(leak_file)
            status = "FILTRACIÓN" if has_leak else ("SIN FILTRACIONES" if email in normal_emails else "Correos de abuso no se buscan en filtraciones")
            print(f"  - {email}: {status}")
            if has_leak:
                print(f"    Detalles en: {leak_file}")
                if os.path.exists(raw_file):
                    print(f"    Raw JSON: {raw_file}")
    else:
        print("No se encontraron correos en WHOIS.")

    print(f"\nFiltraciones detectadas (por correos): {'Sí' if leaks_found else 'No'}")
    print(f"Filtraciones relacionadas con el dominio: {'Sí' if domain_leaks else 'No'}")
    print(f"Puertos abiertos: {open_ports if open_ports else 'Ninguno'}")
    print("\nScript completado.")

# --- Ejecución Principal ---
def main():
    load_dotenv()
    
    try:
        # Verificar API key antes de continuar
        api_key = os.getenv('INTELX_KEY')
        if not api_key:
            print("ADVERTENCIA: La variable de entorno 'INTELX_KEY' no está configurada.")
            print("La comprobación de filtraciones será omitida.")
            print("Para habilitar esta funcionalidad, configure INTELX_KEY en el archivo .env\n")
        else:
            # Configurar endpoint de API
            use_free = input("Usar endpoint de capa free/edu de Intelligence X (free.intelx.io)? (S/n): ").lower().strip() in ['s', 'si', 'y', 'yes', '']
            api_root = 'https://free.intelx.io' if use_free else 'https://2.intelx.io'

        domain = get_domain_input()
        # Crear carpeta de resultados para este dominio
        results_dir = get_results_dir(domain)
        
        # 1. WHOIS y Correos (guardar en carpeta)
        emails, normal_emails = get_whois_info(domain, results_dir)

        # 2. Comprobación de filtraciones
        leaks_found = check_leaks(normal_emails, api_key, api_root, results_dir) if api_key else False
        
        # 3. DNS (NS, MX, A, IP)
        ip_address = get_dns_info(domain)
        
        # 4. Estado y Puertos
        active, open_ports = check_status_and_ports(domain, ip_address)
        
        # 5. Filtraciones del dominio
        domain_leaks = check_domain_leaks(domain, api_key, api_root, results_dir) if api_key else False
        
        # 6. Resumen final (usar paths en carpeta)
        print_summary(domain, ip_address, emails, normal_emails, leaks_found, open_ports, active, domain_leaks, results_dir)

    except KeyboardInterrupt:
        print("\n\nOperación interrumpida por el usuario. Saliendo.")
        sys.exit(1)
    except Exception as e:
        print(f"\nHa ocurrido un error inesperado: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
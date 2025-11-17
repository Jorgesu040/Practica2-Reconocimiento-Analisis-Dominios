from intelxapi import intelx
import os
import json
from dotenv import load_dotenv

load_dotenv()


def check_leaks(emails) -> bool:
    """Comprueba los correos en Intelligence X. Devuelve True si se encontraron filtraciones."""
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
            results = intelx_api.search(email, timeout=15) or {}
        except Exception as e:
            print(f"  Error al buscar {email}: {e}")
            continue

        safe = email.replace('@', '_at_').replace('.', '_')
        raw_fname = f"raw_results_{safe}.json"
        try:
            with open(raw_fname, 'w', encoding='utf-8') as rf:
                json.dump(results, rf, ensure_ascii=False, indent=2)
            print(f"  Resultado crudo guardado en: {raw_fname}")
        except Exception as ef:
            print(f"  No se pudo guardar el resultado crudo: {ef}")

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


if __name__ == '__main__':
    import sys
    emails = sys.argv[1:] or ["test@example.com"]
    check_leaks(emails)

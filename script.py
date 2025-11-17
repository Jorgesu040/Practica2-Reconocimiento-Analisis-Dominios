def get_domain_input():
    """Obtiene el dominio del usuario (argumento o input) y pide confirmación."""
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = input("Introduzca el nombre de dominio: ")

    print(f"El dominio introducido es: {domain}")
    
    continuar = input("¿Desea continuar? (S/n): ").lower().strip()
    if continuar not in ['s', 'si', 'y', 'yes', '']:
        print("Operación cancelada.")
        sys.exit(1)
        
    print("Continuando con la operación...")
    return domain

# --- Ejecución Principal ---
def main():
    try:
        domain = get_domain_input()
    except KeyboardInterrupt:
        print("\n\nOperación interrumpida por el usuario. Saliendo.")
        sys.exit(1)
    except Exception as e:
        print(f"\nHa ocurrido un error inesperado: {e}")
        sys.exit(1)
if __name__ == "__main__":
    main()
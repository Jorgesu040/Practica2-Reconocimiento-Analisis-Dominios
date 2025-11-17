#!/bin/bash


echo "Empezando el script "

if [[ -z "$1" ]]; then
    read -r -p "Introduzca el nombre de dominio: " DOMINIO
else
    DOMINIO="$1"
fi

echo "El dominio introducido es: $DOMINIO"

echo "Desea continuar? (S/n)"

read -r CONTINUAR

if [[ "$CONTINUAR" == "S" || "$CONTINUAR" == "s" || -z "$CONTINUAR" ]]; then
    echo "Continuando con la operación..."
else
    echo "Operación cancelada."
    exit 1
fi

echo "=========================================="
echo "WHOIS"
echo "=========================================="

WHOIS_INFO=$(whois -H "$DOMINIO")

echo "$WHOIS_INFO" > whois_$DOMINIO.txt
echo -e "Registro WHOIS guardado en: whois_$DOMINIO.txt\n"

echo -e "Resultado del WHOIS para $DOMINIO:\n"

# Registro WHOIS del dominio
echo "$WHOIS_INFO" | grep -e "\tRegistry Domain ID:" | head -n 1

# Extraer direcciones de correo del registro WHOIS
echo "Direcciones de correo en el registro WHOIS:"
EMAILS=$(echo "$WHOIS_INFO" | grep -E -o "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

if [[ -z "$EMAILS" ]]; then
    echo "No se encontraron direcciones de correo en el registro WHOIS."
else
    
    UNIQUE_EMAILS=$(echo "$EMAILS" | sort -u )
    ABUSE_EMAILS=$(echo "$UNIQUE_EMAILS" | grep -i "abuse")
    NON_ABUSE_EMAILS=$(echo "$UNIQUE_EMAILS" | grep -iv "abuse")

    echo -e "Correos de contacto encontrados:"

    if [[ -n "$NON_ABUSE_EMAILS" ]]; then
        echo -e "$NON_ABUSE_EMAILS\n"
    else
        echo "No se encontraron direcciones de correo."
    fi

    if [[ -n "$ABUSE_EMAILS" ]]; then
        echo -e "Direcciones de correo de contacto de abuso:"
        echo -e "$ABUSE_EMAILS\n"
    else
        echo "No se encontraron direcciones de correo de contacto de abuso."
    fi

    if [[ -n "$UNIQUE_EMAILS" ]]; then
        echo -e "Total de direcciones de correo únicas encontradas: $(echo "$UNIQUE_EMAILS" | wc -l)"
        echo -e "$UNIQUE_EMAILS\n"

    fi
fi

# Para la comprobacion de filtraciones de correo electronico he decidido usar
# La herramienta IntellgenceX, y su base de datos de filtraciones

# Para ello, dado que la API oficial requiere pago, he optado por usar una herramienta que
# hace una consulta al servicio 'Have I been pwned?': https://wkovacs64.github.io/pwned/

LEAKS=$(echo "$UNIQUE_EMAILS" | while read -r email; do
    curl -s "https://api.intelligencex.com/v1/search?query=$email" | jq -r '.[] | .leak | .name'
done)

if [[ -n "$LEAKS" ]]; then
    echo -e "Filtraciones encontradas:"
    echo -e "$LEAKS\n"
else
    echo "No se encontraron filtraciones."
fi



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
# hace una consulta al servicio de IntelligenceX que para estudiantes ofrece una capa gratuita a la API

echo "=========================================="
echo "COMPROBACIÓN DE FILTRACIONES"
echo "=========================================="

echo "En proceso, mirar API y toa la paranoia"

echo "=========================================="
echo "INFORMACIÓN DNS"
echo "=========================================="

# Obtener servidores NS (Name Servers)
echo "Servidores NS (Name Servers):"
NS_SERVERS=$(dig +short NS "$DOMINIO")
if [[ -n "$NS_SERVERS" ]]; then
    echo "$NS_SERVERS"
else
    echo "No se encontraron servidores NS."
fi
echo ""

# Obtener servidores MX (Mail Exchange)
echo "Servidores MX (Mail Exchange):"
MX_SERVERS=$(dig +short MX "$DOMINIO")
if [[ -n "$MX_SERVERS" ]]; then
    echo "$MX_SERVERS"
else
    echo "No se encontraron servidores MX."
fi
echo ""

# Obtener dirección IP del dominio
echo "Dirección IP del dominio:"
IP_ADDRESS=$(dig +short A "$DOMINIO" | head -n 1)
if [[ -n "$IP_ADDRESS" ]]; then
    echo "$IP_ADDRESS"
else
    echo "No se pudo resolver la dirección IP del dominio."
    exit 1
fi
echo ""

echo "=========================================="
echo "COMPROBACIÓN DE ESTADO Y ESCANEO DE PUERTOS"
echo "=========================================="

# Comprobar si el dominio está activo
echo "Comprobando si el dominio está activo..."
if ping -c 3 "$DOMINIO" &> /dev/null; then
    echo "El dominio $DOMINIO está activo."
else
    echo "El dominio $DOMINIO no responde a ping. Intentando conexión HTTP..."
    if curl -s --head --request GET "http://$DOMINIO" | grep "200\|301\|302" > /dev/null; then
        echo "El dominio $DOMINIO está activo (responde HTTP)."
    else
        echo "El dominio $DOMINIO no parece estar activo."
    fi
fi
echo ""

# Escanear los 10 puertos más comunes
echo "Escaneando los 10 puertos más comunes en $IP_ADDRESS..."
# Puertos comunes: 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 80 (HTTP), 
# 110 (POP3), 143 (IMAP), 443 (HTTPS), 3306 (MySQL), 3389 (RDP)
COMMON_PORTS="21,22,23,25,80,110,143,443,3306,3389"


SCAN_RESULT=$(nmap -p "$COMMON_PORTS" "$IP_ADDRESS" 2>&1)
echo "$SCAN_RESULT"

# Extraer puertos abiertos
OPEN_PORTS=$(echo "$SCAN_RESULT" | grep "open" | awk '{print $1}')

if [[ -n "$OPEN_PORTS" ]]; then
    echo -e "\nPuertos abiertos encontrados:"
    echo "$OPEN_PORTS"
else
    echo -e "\nNo se encontraron puertos abiertos en los puertos más comunes."
fi


echo ""
echo "=========================================="
echo "RESUMEN FINAL"
echo "=========================================="
echo "Dominio: $DOMINIO"
echo "IP: $IP_ADDRESS"
echo "Archivo WHOIS: whois_$DOMINIO.txt"
echo "Script completado exitosamente."



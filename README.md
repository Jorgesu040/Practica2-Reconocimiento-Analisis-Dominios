# README

## Introducción

- El siguiente repositiorio contiene el siguiente ejericio como parte de la asignatura de Introducción a la Seguridad Informática

## Contenido

1. Desarrollar un script para automatizar las siguientes acciones relacionadas con la identificación y enumeración. El alumno puede elegir el lenguaje de programación que prefiera. En la memoria se debe incluir una descripción del desarrollo realizado y un caso de uso con los resultados obtenidos. La herramienta debe realizar automáticamente las siguientes tareas a partir de un dominio proporcionado:

    - Obtener el registro WHOIS del dominio.
    - Verificar si existen direcciones de correo en el WHOIS y comprobar si están involucradas en filtraciones.
    - Comprobar si el dominio está activo y realizar un escaneo de los 10 puertos más comunes.
    - Mostrar información del dominio, servidores NS y MX, así como detalles sobre filtraciones y puertos abiertos.

## Datos relevantes

- Para esta pracica se ha optado por el desarrollo del programa en bash.
1. Los programas usados en esta práctica son:
    1. `whois` — info WHOIS
    2. `dig` (de dnsutils) — DNS (NS, MX)
    3. `nmap` — escaneo de puertos (recomendado)
    4. `curl` — comprobación HTTP / llamadas a APIs (p. ej. HIBP)
    5. `grep`, `sed`, `awk` — parsing
    6. `nc` / `netcat` — comprobación TCP simple (opcional)
    7. `jq` — si quieres producir/parsear JSON en salida (muy recomendable)

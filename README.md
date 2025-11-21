# README

## Introducción

Este repositorio contiene un ejercicio práctico como parte de la asignatura de Introducción a la Seguridad Informática. El proyecto implementa una herramienta automatizada para la identificación y enumeración de información de dominios.

## Enunciado

Desarrollar un script para automatizar las siguientes acciones relacionadas con la identificación y enumeración. El alumno puede elegir el lenguaje de programación que prefiera. En la memoria se debe incluir una descripción del desarrollo realizado y un caso de uso con los resultados obtenidos. La herramienta debe realizar automáticamente las siguientes tareas a partir de un dominio proporcionado:

    - Obtener el registro WHOIS del dominio.
    - Verificar si existen direcciones de correo en el WHOIS y comprobar si están involucradas en filtraciones.
    - Comprobar si el dominio está activo y realizar un escaneo de los 10 puertos más comunes.
    - Mostrar información del dominio, servidores NS y MX, así como detalles sobre filtraciones y puertos abiertos.

## Descripción del Proyecto

Este script automatiza las siguientes acciones de reconocimiento y enumeración de dominios:

- **Obtener el registro WHOIS del dominio** y guardarlo en archivos de texto
- **Extraer y verificar direcciones de correo** encontradas en el registro WHOIS
- **Comprobar filtraciones de datos** asociadas a correos y dominios mediante Intelligence X API
- **Obtener información DNS**: servidores NS (Name Servers), MX (Mail Exchange) y registros A (dirección IP)
- **Verificar disponibilidad del dominio** mediante peticiones HTTP/HTTPS
- **Escanear los 10 puertos más comunes** utilizando Nmap
- **Generar un resumen completo** con toda la información recopilada

## Implementación

**Lenguaje:** Python 3

El proyecto fue inicialmente desarrollado en Bash y posteriormente migrado a Python para aprovechar las siguientes ventajas:

- Mejor manejo de excepciones y errores
- Integración nativa con APIs REST (Intelligence X)
- Librerías especializadas para cada tarea
- Código más mantenible y estructurado
- Salida formateada y profesional
- Almacenamiento de resultados en múltiples formatos (JSON, TXT)

### Dependencias del Sistema

El script requiere que `nmap` esté instalado en el sistema:

```bash
# Ubuntu/Debian
sudo apt-get install nmap
```

### Librerías Python Utilizadas

1. **`python-whois`** — Obtención de información WHOIS
2. **`dnspython`** — Resolución DNS (NS, MX, A records)
3. **`python-nmap`** — Escaneo de puertos
4. **`requests`** — Peticiones HTTP/HTTPS para verificar disponibilidad
5. **`intelxapi`** — Búsqueda de filtraciones en Intelligence X
6. **`python-dotenv`** — Gestión de variables de entorno

## Instalación

### 1. Clonar el repositorio

```bash
git clone <url-del-repositorio>
cd Practica2ISIN
```

### 2. Crear y activar entorno virtual

```bash
python3 -m venv venv
source venv/bin/activate  # En Linux/Mac
```

### 3. Instalar dependencias

```bash
pip install python-whois dnspython python-nmap requests intelxapi python-dotenv
```

### 4. Configurar variables de entorno (opcional)

Para utilizar la funcionalidad de búsqueda de filtraciones, se necesita una clave API de Intelligence X:

```bash
# Crear archivo .env en la raíz del proyecto
echo "INTELX_KEY=tu_clave_api_aqui" > .env
```

> **Nota:** La API gratuita de Intelligence X está disponible para estudiantes en `https://intelx.io`

## Uso

### Ejecución básica

```bash
# Forma 1: Pasar el dominio como argumento
python script.py ejemplo.com

# Forma 2: Sin argumentos (solicitará el dominio interactivamente)
python script.py
```

### Ejecución con privilegios elevados (recomendado)

Para aprovechar el escaneo SYN de Nmap (más rápido):

```bash
sudo python script.py ejemplo.com
# o con entorno virtual:
sudo /ruta/al/venv/bin/python script.py ejemplo.com
```

### Ejemplos de uso

```bash
# Analizar un dominio específico
python script.py google.com

# Analizar una IP
python script.py 8.8.8.8

# Con entorno virtual activado y sudo
sudo venv/bin/python script.py microsoft.com
```

## Archivos de Salida

El script genera los siguientes archivos:

- `whois_<dominio>.txt` — Información WHOIS formateada
- `whois_<dominio>_raw.txt` — Información WHOIS en formato raw
- `leaks_<email>.txt` — Detalles de filtraciones por correo electrónico
- `raw_results_<email>.json` — Respuesta completa de Intelligence X por correo
- `leaks_domain_<dominio>.txt` — Filtraciones relacionadas con el dominio
- `raw_results_domain_<dominio>.json` — Respuesta completa de Intelligence X para el dominio

## Notas Técnicas

### Privilegios de Ejecución

- **Sin sudo:** Usa TCP Connect scan (más lento)
- **Con sudo:** Usa SYN scan (más rápido y sigiloso)

### Limitaciones de la API

- La versión gratuita de Intelligence X tiene límites de uso
- Requiere registro para obtener clave API
- Endpoint gratuito: `https://free.intelx.io`

## Estructura del Código

```
script.py
├── get_domain_input()          # Entrada y sanitización del dominio
├── get_whois_info()            # Obtención de WHOIS y extracción de correos
├── check_leaks()               # Verificación de filtraciones por correo
├── check_domain_leaks()        # Verificación de filtraciones del dominio
├── get_dns_info()              # Información DNS (NS, MX, A)
├── check_status_and_ports()    # Estado y escaneo de puertos
├── print_summary()             # Resumen final
└── main()                      # Flujo principal de ejecución
```

## Migración de Bash a Python

El proyecto original fue implementado en Bash (`Script.sh`) y posteriormente migrado a Python por las siguientes razones:

Inicialmente se desarrolló el script en Bash, aprovechando su utilidad para automatizar tareas del sistema y usar herramientas como `whois`, `dig` o `nmap`. Sin embargo, durante el desarrollo surgieron limitaciones importantes, especialmente al comprobar filtraciones de correos electrónicos.

El script Bash utilizaba `curl` para consultar APIs como Intelligence X, pero aparecieron dos problemas principales:

1. **Parsing complejo:** Analizar respuestas JSON en Bash, incluso con `jq`, resulta difícil, poco flexible y propenso a errores.
2. **Gestión de APIs:** Manejar claves, errores HTTP y consultas múltiples se volvió poco mantenible.

Dadas estas limitaciones, se ha optado por migrar el proyecto a un lenguaje más robusto y adecuado para trabajar con parsing de datos y APIs.

**Comparativa de herramientas:**

| Funcionalidad | Bash | Python |
|--------------|------|--------|
| WHOIS | Comando `whois` | Librería `python-whois` |
| DNS | Comando `dig` | Librería `dnspython` |
| Escaneo puertos | Comando `nmap` | Librería `python-nmap` |
| HTTP | `curl` | Librería `requests` |
| Parsing | `grep`, `sed`, `awk` | Expresiones regulares nativas |
| JSON | `jq` | Módulo `json` nativo |

## Autor

Jorge - Práctica 2 de Introducción a la Seguridad Informática

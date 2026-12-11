# EML Triage CLI

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-success)](#requisitos)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20Linux-informational?logo=linux&logoColor=white)](#instalación)
[![Version](https://img.shields.io/badge/Version-0.3.1-informational)](#versionado-semver)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Herramienta de línea de comandos (CLI) desarrollada en Python puro (sin dependencias externas) para el **análisis estático y triaje inicial seguro de correos electrónicos (`.eml`)** en entornos Linux.

---

## ¿Para qué sirve?

Cuando se investiga un correo sospechoso o un posible incidente de *phishing*, abrir el mensaje directamente en un cliente de correo o navegador puede filtrar información (píxeles de rastreo, carga de recursos remotos) o exponer al analista a enlaces y adjuntos maliciosos.

**EML Triage CLI** automatiza la primera fase de inspección de forma **100 % offline**:

* **Análisis de cabeceras y autenticación:** Extrae `From`, `To`, `Cc`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID` y evalúa los resultados de `SPF`, `DKIM` y `DMARC`.
* **Reconstrucción de ruta (`Received`):** Ordena los saltos de servidores intermedios y extrae las direcciones IP involucradas.
* **Detección de suplantación y dominios:** Identifica discrepancias entre `From` vs `Reply-To` / `Return-Path` y detecta dominios internacionalizados en *punycode* (`xn--`).
* **Extracción de adjuntos (`adjuntos/`) y enlaces originales (`enlaces_raw.txt`):** Guarda los archivos adjuntos extraídos con nombres seguros en la subcarpeta `adjuntos/` y exporta las URLs tal cual venían en el correo (con entidades HTML decodificadas, como `&amp;` -> `&`) en `enlaces_raw.txt`.
* **Inspección de adjuntos y análisis con herramientas de Kali:** Calcula `SHA256` y `MD5` del `.eml` y de cada adjunto; alerta sobre extensiones de riesgo, dobles extensiones, discrepancias MIME y firmas binarias (`MZ`, `ELF`), y ejecuta automáticamente las utilidades disponibles en el sistema:
  * **General:** `file` y `exiftool` (metadatos, firmas y tipo real).
  * **PDF:** `pdfid` y `pdfinfo` (detección de `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, metadatos y estructura).
  * **Ofimática / comprimidos:** `unzip`, `7z` y `olevba` (listado de contenido y detección de indicadores de macros/ejecución).
  * **Binarios / scripts / archivos con alertas:** `strings` y `binwalk` (cadenas legibles y firmas embebidas).
* **Artefactos seguros para análisis:** Genera un reporte legible (`reporte_analisis.txt`) y una vista HTML aislada (`vista_correo.html`) con `Content-Security-Policy` restrictiva, sin conexiones externas y con soporte local para imágenes embebidas (`cid:`), todo organizado en subcarpetas por muestra y empaquetado en `.tar.gz` o `.zip` (o dejado sin comprimir con `--no-archive`).

---

## ¿A quién va dirigido?

* **Analistas SOC y equipos DFIR:** Para acelerar el triaje inicial de alertas de *phishing*, extraer evidencias/adjuntos y documentar hallazgos con hashes y reportes estandarizados.
* **Investigadores de seguridad y Bug Hunters:** Para inspeccionar correos capturados en pruebas o auditorías sin depender de herramientas pesadas.
* **Administradores de sistemas, áreas operativas y estudiantes de ciberseguridad:** Como utilidad portable, auditable y fácil de integrar en flujos de trabajo en Linux.

---

## Estructura del repositorio

```text
eml-triage-cli/
├── src/
│   └── eml_triage.py          # Código principal de la CLI
├── examples/
│   └── sample_phishing.eml    # Muestra sintética para pruebas
├── output/                    # Directorio de salida por defecto (ignorado en git)
├── install.sh                 # Instalador global en /usr/local/bin/eml-triage
├── LICENSE                    # Licencia MIT
├── .gitignore
└── README.md
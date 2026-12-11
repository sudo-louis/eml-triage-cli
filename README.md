# EML Triage CLI

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-success)](#requisitos)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20Linux-informational?logo=linux&logoColor=white)](#instalación)
[![Version](https://img.shields.io/badge/Version-0.4.0-informational)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Herramienta de línea de comandos (CLI) desarrollada en Python puro (sin dependencias externas) para el **análisis estático y triaje inicial seguro de correos electrónicos (`.eml`)** en entornos Linux.

---

## ¿Para qué sirve?

Cuando se investiga un correo sospechoso o un posible incidente de *phishing*, abrir el mensaje directamente en un cliente de correo o navegador puede filtrar información (píxeles de rastreo, carga de recursos remotos) o exponer al analista a enlaces y adjuntos maliciosos.

**EML Triage CLI** automatiza la primera fase de inspección de forma **100 % offline**:

* **Análisis de cabeceras y autenticación:** Extrae `From`, `To`, `Cc`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID` y evalúa `SPF`, `DKIM` y `DMARC` (con respaldo en `ARC-Authentication-Results`, `Received-SPF` y `DKIM-Signature`).
* **Reconstrucción de ruta (`Received`):** Ordena los saltos de servidores intermedios y extrae las direcciones IP involucradas.
* **Detección de suplantación, *punycode* y *lookalikes*:** Identifica discrepancias entre `From` vs `Reply-To` / `Return-Path`, dominios IDN (`xn--`) y dominios similares a una lista de dominios conocidos (`--known-domains`).
* **Extracción de adjuntos (`adjuntos/`), enlaces originales (`enlaces_raw.txt`) y resumen JSON (`resumen.json`):** Guarda los adjuntos filtrables por extensión (`--ext`), exporta las URLs tal cual venían en el correo (con entidades HTML decodificadas) y genera un `resumen.json` dentro de cada paquete.
* **Inspección de adjuntos y análisis con herramientas de Kali:** Calcula `SHA256` y `MD5` del `.eml` y de cada adjunto; analiza XML en busca de entidades externas (`XXE`), etiquetas activas o esquemas remotos; alerta sobre extensiones de riesgo, dobles extensiones, discrepancias MIME y firmas binarias (`MZ`, `ELF`), y ejecuta automáticamente las utilidades disponibles en el sistema:
  * **General:** `file` y `exiftool`.
  * **PDF:** `pdfid` y `pdfinfo`.
  * **Ofimática / comprimidos:** `unzip`, `7z` y `olevba`.
  * **Binarios / scripts / alertas:** `strings` y `binwalk`.
* **Artefactos seguros para análisis:** Genera `reporte_analisis.txt` y `vista_correo.html` con `Content-Security-Policy` restrictiva, sin conexiones externas y con soporte local para imágenes embebidas (`cid:`), organizados en subcarpetas por muestra.

---

## ¿A quién va dirigido?

* **Analistas SOC y equipos DFIR:** Para acelerar el triaje inicial de alertas de *phishing*, extraer evidencias/adjuntos y documentar hallazgos con hashes, JSON y reportes estandarizados.
* **Investigadores de seguridad y Bug Hunters:** Para inspeccionar correos capturados en pruebas o auditorías sin depender de herramientas pesadas.
* **Administradores de sistemas, áreas operativas y estudiantes de ciberseguridad:** Como utilidad portable, auditable y fácil de integrar en flujos de trabajo en Linux.

---

## Estructura del repositorio

```text
eml-triage-cli/
├── src/
│   └── eml_triage.py              # Código principal de la CLI
├── examples/
│   ├── sample_phishing.eml        # Muestra sintética base
│   ├── sample_auth_fail.eml       # Muestra ficticia con fallo de autenticación
│   └── sample_risky_attachment.eml # Muestra ficticia con adjunto de doble extensión
├── output/                        # Directorio de salida por defecto (ignorado en git)
├── install.sh                     # Instalador/desinstalador global en /usr/local/bin/eml-triage
├── CHANGELOG.md                   # Historial de versiones (SemVer)
├── LICENSE                        # Licencia MIT
├── .gitignore
└── README.md
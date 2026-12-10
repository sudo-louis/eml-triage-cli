# EML Triage CLI

Herramienta de línea de comandos (CLI) en Python—basada exclusivamente en la librería estándar—para el **análisis estático y triaje inicial seguro** de archivos de correo electrónico (`.eml`) en entornos Linux, sin depender de servicios externos ni ejecutar contenido activo.

## ¿Para qué sirve y a quién va dirigido?

* **Para qué es:** Permite inspeccionar correos sospechosos o incidentes de *phishing* de forma rápida y reproducible: extrae cabeceras y resultados de autenticación (`SPF`, `DKIM`, `DMARC`), reconstruye saltos `Received`, detecta discrepancias de dominio o *punycode* (`xn--`), calcula hashes (`SHA256` y `MD5`), evalúa riesgos en adjuntos y en el cuerpo HTML, y genera un paquete con `reporte_analisis.txt` y `vista_correo.html` neutralizada para inspección *offline*.
* **A quién va dirigido:** Analistas SOC y de respuesta a incidentes (DFIR), equipos de ciberseguridad, estudiantes y *bug hunters* que necesiten un triaje local ligero, auditable y listo para publicar o adaptar en GitHub.

## Requisitos

* Python 3.10 o superior (solo librería estándar; no requiere `.env` ni `pip install`).
* Sistema operativo Linux (probado en entornos tipo Kali Linux / Ubuntu).

## Instalación rápida

```bash
git clone <url-de-tu-repositorio>
cd eml-triage-cli
chmod +x src/eml_triage.py
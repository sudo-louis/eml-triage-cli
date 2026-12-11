# Changelog

Todos los cambios notables de este proyecto se documentan siguiendo el formato **Mayor.Menor.Parche** (`MAJOR.MINOR.PATCH`).

## [0.4.0] - 2026-12-11
### Añadido
* Filtro de adjuntos por extensión mediante `--ext` (ej. `--ext pdf,xml`).
* Análisis estático seguro de archivos `.xml` (detección de entidades externas XXE, etiquetas activas y esquemas remotos).
* Respaldo de cabeceras de autenticación (`ARC-Authentication-Results`, `Received-SPF` y `DKIM-Signature`) cuando `Authentication-Results` no está presente.
* Detección de dominios similares a conocidos (`--known-domains`) con cálculo de distancia y coincidencia de marca.
* Resumen tabular compacto por lote mediante `--summary`.
* Generación de `resumen.json` dentro de cada paquete o subcarpeta en modo `triage`.
* Soporte para desinstalación limpia con `./install.sh --uninstall` y muestras ficticias adicionales en `examples/`.

## [0.3.1] - 2026-12-11
### Corregido
* Nombre de archivo temporal limpio (`sample.<ext>`) durante la inspección de adjuntos para evitar que `pdfid` interprete corchetes en nombres de archivo como comodines.

## [0.3.0] - 2026-12-11
### Añadido
* Extracción de adjuntos en la subcarpeta `adjuntos/` con nombres sanitizados.
* Archivo `enlaces_raw.txt` con las URLs originales sin defang y con entidades HTML decodificadas.
* Integración con herramientas CLI de Kali (`file`, `exiftool`, `pdfid`, `pdfinfo`, `unzip`, `7z`, `olevba`, `strings`, `binwalk`).

## [0.2.0] - 2026-12-11
### Añadido
* Subcarpetas por muestra (`<nombre>_<sha256[:10]>/`) al exportar en `triage`.
* Defanging aplicado sobre nodos de texto visibles en `vista_correo.html`.
* Bandera `-V` / `--version` con esquema `Mayor.Menor.Parche` y texto de ayuda (`-h` / `--help`) con párrafo introductorio de 3 líneas y detalle de `-o` / `--output`.

## [0.1.0] - 2026-12-11
### Añadido
* Versión inicial de `eml-triage` en Python estándar con subcomandos `triage`, `iocs` y `headers`, análisis heurístico de cabeceras/HTML/adjuntos y empaquetado `.tar.gz` / `.zip`.
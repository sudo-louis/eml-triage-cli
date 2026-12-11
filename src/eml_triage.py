#!/usr/bin/env python3
"""
eml_triage.py - Herramienta CLI en Python (librería estándar) para análisis
estático y triaje inicial seguro de archivos de correo electrónico (.eml).
"""

from __future__ import annotations

__version__ = "0.4.0"

import argparse
import base64
import hashlib
import html
import ipaddress
import json
import mimetypes
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


RISKY_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".com", ".pif", ".cpl",
    ".jar", ".iso", ".img", ".vhd", ".vhdx", ".lnk", ".url", ".reg", ".chm",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam", ".ppam",
    ".apk", ".app", ".dmg", ".sh", ".py", ".rb", ".pl",
}

DOUBLE_EXT_SECOND_STAGE = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi",
    ".lnk", ".jar", ".zip", ".rar", ".7z", ".iso",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "lnkd.in",
    "tiny.cc", "cli.re", "s.id",
}

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_REGEX = re.compile(r"""https?://[^\s<>"')\]]+""", re.IGNORECASE)
DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
)


@dataclass
class ReceivedHop:
    index: int
    from_host: str
    by_host: str
    ips: list[str]
    timestamp: str
    raw: str


@dataclass
class ToolInspectionResult:
    tool: str
    available: bool
    returncode: int | None
    output: str


@dataclass
class AttachmentInfo:
    filename: str
    safe_filename: str
    content_type: str
    disposition: str
    content_id: str
    size_bytes: int
    sha256: str
    md5: str
    raw_bytes: bytes = field(repr=False, default=b"")
    risks: list[str] = field(default_factory=list)
    tool_inspections: list[ToolInspectionResult] = field(default_factory=list)


@dataclass
class LinkInfo:
    href: str
    text: str
    domain: str
    is_ip_literal: bool
    is_shortener: bool
    text_domain_mismatch: bool


@dataclass
class HtmlFindings:
    has_scripts: bool = False
    script_count: int = 0
    event_handlers: list[str] = field(default_factory=list)
    dangerous_schemes: list[str] = field(default_factory=list)
    has_forms: bool = False
    has_password_inputs: bool = False
    links: list[LinkInfo] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)


@dataclass
class Finding:
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    category: str
    description: str


@dataclass
class EmailAnalysis:
    source_file: str
    eml_size_bytes: int
    eml_sha256: str
    eml_md5: str
    headers: dict[str, Any]
    received_hops: list[ReceivedHop]
    received_ips: list[str]
    domains: list[str]
    punycode_domains: list[str]
    lookalike_domains: list[dict[str, str]]
    urls: list[str]
    attachments: list[AttachmentInfo]
    html_findings: HtmlFindings
    text_body: str
    sanitized_html_body: str
    findings: list[Finding]
    errors: list[str]


class SafeHtmlAnalyzer(HTMLParser):
    """Analiza etiquetas y atributos HTML sin ejecutar contenido activo."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_count = 0
        self.event_handlers: list[str] = []
        self.dangerous_schemes: list[str] = []
        self.has_forms = False
        self.has_password_inputs = False
        self.links: list[LinkInfo] = []
        self._current_link_href: str | None = None
        self._current_link_text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "script":
            self.script_count += 1
        elif tag_l == "form":
            self.has_forms = True
        elif tag_l == "input":
            if attr_map.get("type", "").strip().lower() == "password":
                self.has_password_inputs = True
        elif tag_l == "a":
            self._current_link_href = attr_map.get("href", "").strip()
            self._current_link_text_parts = []

        for attr_name, attr_val in attr_map.items():
            val_clean = attr_val.strip()
            if attr_name.startswith("on"):
                self.event_handlers.append(f"<{tag_l} {attr_name}>")
            if attr_name in {"href", "src", "action", "formaction", "data"}:
                low_val = re.sub(r"\s+", "", val_clean).lower()
                if low_val.startswith(
                    ("javascript:", "vbscript:", "data:text/html", "data:application/")
                ):
                    self.dangerous_schemes.append(f"{attr_name}={val_clean[:120]}")

    def handle_data(self, data: str) -> None:
        if self._current_link_href is not None:
            self._current_link_text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_link_href is not None:
            href = self._current_link_href
            text = " ".join("".join(self._current_link_text_parts).split()).strip()
            self._current_link_href = None
            self._current_link_text_parts = []

            parsed = urlparse(href)
            host = (parsed.hostname or "").lower().strip(".")
            is_ip = is_valid_ipv4_or_v6(host)
            is_short = host in URL_SHORTENERS or any(
                host.endswith(f".{s}") for s in URL_SHORTENERS
            )

            text_domains = extract_domains_from_text(text)
            mismatch = False
            if host and text_domains:
                if not any(
                    host == td or host.endswith(f".{td}") or td.endswith(f".{host}")
                    for td in text_domains
                ):
                    mismatch = True

            if href:
                self.links.append(
                    LinkInfo(
                        href=href,
                        text=text[:200],
                        domain=host,
                        is_ip_literal=is_ip,
                        is_shortener=is_short,
                        text_domain_mismatch=mismatch,
                    )
                )


def is_valid_ipv4_or_v6(candidate: str) -> bool:
    if not candidate:
        return False
    cleaned = candidate.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def sanitize_filename(filename: str, fallback: str) -> str:
    base = Path(filename or fallback).name
    cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", base).strip(" .")
    return cleaned or fallback


def _temp_probe_name(filename: str) -> str:
    """Genera un nombre temporal seguro sin caracteres glob ([], ?, *) para herramientas CLI."""
    ext = Path(filename or "").suffix.lower()
    if not ext or not re.fullmatch(r"\.[a-z0-9]{1,10}", ext):
        ext = ".bin"
    return f"sample{ext}"


def defang_value(value: str, enabled: bool = True) -> str:
    if not enabled or not value:
        return value
    out = re.sub(r"(?i)^https://", "hxxps://", value)
    out = re.sub(r"(?i)^http://", "hxxp://", out)
    out = out.replace("https://", "hxxps://").replace("http://", "hxxp://")
    out = out.replace("[.]", ".")
    out = out.replace(".", "[.]")
    out = out.replace("@", "[@]")
    return out


def defang_text_block(text: str, enabled: bool = True) -> str:
    if not enabled or not text:
        return text

    def _repl_url(m: re.Match[str]) -> str:
        u = m.group(0)
        u = re.sub(r"(?i)^https://", "hxxps://", u)
        u = re.sub(r"(?i)^http://", "hxxp://", u)
        return u.replace(".", "[.]")

    text = URL_REGEX.sub(_repl_url, text)
    text = IP_REGEX.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    text = re.sub(
        r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
        lambda m: f"{m.group(1)}[@]{m.group(2).replace('.', '[.]')}",
        text,
    )
    return text


def defang_html_text_nodes(sanitized_html: str, enabled: bool = True) -> str:
    """Aplica defanging únicamente al texto visible fuera de etiquetas/atributos HTML."""
    if not enabled or not sanitized_html:
        return sanitized_html

    parts = re.split(r"(<[^>]+>)", sanitized_html)
    for idx, token in enumerate(parts):
        if token and not token.startswith("<"):
            parts[idx] = defang_text_block(token, enabled=True)
    return "".join(parts)


def compute_hashes(data: bytes) -> tuple[str, str]:
    return hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()


def extract_domains_from_text(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in DOMAIN_REGEX.findall(text or ""):
        dom = match.lower().strip(".")
        if is_valid_ipv4_or_v6(dom):
            continue
        if dom not in seen:
            seen.add(dom)
            found.append(dom)
    return found


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def detect_lookalike_domains(domains: list[str], known_domains: list[str]) -> list[dict[str, str]]:
    """Detecta dominios parecidos a dominios conocidos sin ser exactos ni subdominios legítimos."""
    known_clean = [d.lower().strip(".") for d in known_domains if d.strip()]
    if not known_clean:
        return []

    suspects: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for dom in domains:
        d = dom.lower().strip(".")
        if d in known_clean:
            continue
        for kd in known_clean:
            if d.endswith(f".{kd}"):
                continue
            d_base = d.split(".", 1)[0]
            k_base = kd.split(".", 1)[0]
            dist = _levenshtein_distance(d_base, k_base)
            contains_brand = len(k_base) >= 4 and k_base in d and d != kd
            if (0 < dist <= 2 and len(k_base) >= 5) or contains_brand:
                pair = (d, kd)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    reason = (
                        f"contiene marca '{k_base}'"
                        if contains_brand
                        else f"distancia de edición={dist} respecto a '{kd}'"
                    )
                    suspects.append({"domain": d, "similar_to": kd, "reason": reason})

    return suspects


def parse_auth_results(msg: Any) -> dict[str, list[str]]:
    raw_values = [str(v) for v in msg.get_all("Authentication-Results", [])]
    arc_values = [str(v) for v in msg.get_all("ARC-Authentication-Results", [])]
    spf_headers = [str(v) for v in msg.get_all("Received-SPF", [])]
    dkim_headers = [str(v) for v in msg.get_all("DKIM-Signature", [])]

    result: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}

    for src_list in (raw_values, arc_values):
        joined = " ; ".join(src_list)
        if not joined:
            continue
        for mech in ("spf", "dkim", "dmarc"):
            if not result[mech]:
                matches = re.findall(
                    rf"\b{mech}\s*=\s*([a-zA-Z0-9_-]+(?:\s*\([^)]*\))?)",
                    joined,
                    flags=re.IGNORECASE,
                )
                if matches:
                    result[mech] = [m.strip() for m in matches]

    if not result["spf"] and spf_headers:
        for sh in spf_headers:
            m = re.match(r"^\s*([a-zA-Z0-9_-]+)", sh)
            if m:
                result["spf"].append(f"{m.group(1)} (Received-SPF)")

    if not result["dkim"] and dkim_headers:
        for dh in dkim_headers:
            dm = re.search(r"\bd=([a-zA-Z0-9.-]+)", dh)
            result["dkim"].append(f"present (d={dm.group(1)})" if dm else "present")

    return result


def parse_received_hops(received_headers: list[str]) -> tuple[list[ReceivedHop], list[str]]:
    hops: list[ReceivedHop] = []
    ordered_ips: list[str] = []
    seen_ips: set[str] = set()

    for idx, raw in enumerate(reversed(received_headers), start=1):
        compact = " ".join(raw.split())
        from_m = re.search(
            r"\bfrom\s+(.+?)(?=\s+by\b|\s+with\b|\s+id\b|;|$)", compact, re.IGNORECASE
        )
        by_m = re.search(
            r"\bby\s+(.+?)(?=\s+with\b|\s+id\b|\s+for\b|;|$)", compact, re.IGNORECASE
        )
        ts_m = re.search(r";\s*(.+)$", compact)

        from_host = from_m.group(1).strip() if from_m else ""
        by_host = by_m.group(1).strip() if by_m else ""
        timestamp = ts_m.group(1).strip() if ts_m else ""

        hop_ips: list[str] = []
        for cand in re.findall(r"\[?([0-9a-fA-F:.]+)\]?", compact):
            ip_clean = cand.strip("[]")
            if is_valid_ipv4_or_v6(ip_clean) and ip_clean not in hop_ips:
                hop_ips.append(ip_clean)
                if ip_clean not in seen_ips:
                    seen_ips.add(ip_clean)
                    ordered_ips.append(ip_clean)

        hops.append(
            ReceivedHop(
                index=idx,
                from_host=from_host,
                by_host=by_host,
                ips=hop_ips,
                timestamp=timestamp,
                raw=compact,
            )
        )

    return hops, ordered_ips


def analyze_xml_content(filename: str, data: bytes) -> list[str]:
    """Inspección estática segura de archivos XML (incluyendo CFDIs/comprobantes)."""
    risks: list[str] = []
    text = data.decode("utf-8", errors="replace")

    if re.search(r"<!DOCTYPE\b[^>]*<!ENTITY\b", text, re.IGNORECASE | re.DOTALL) or re.search(
        r"<!ENTITY\b[^>]*\b(SYSTEM|PUBLIC)\b", text, re.IGNORECASE
    ):
        risks.append("XML contiene declaración de entidad externa (posible XXE)")

    if re.search(r"<(script|iframe|object|embed)\b", text, re.IGNORECASE):
        risks.append("XML contiene etiquetas activas o embebidas")

    schema_urls = re.findall(r"""(?:schemaLocation|noNamespaceSchemaLocation)\s*=\s*["']([^"']+)["']""", text)
    for su in schema_urls:
        for token in su.split():
            if token.lower().startswith(("http://", "https://", "ftp://")):
                risks.append(f"XML referencia esquema remoto ({token[:100]})")

    return risks


def analyze_attachment_risks(filename: str, content_type: str, data: bytes) -> list[str]:
    risks: list[str] = []
    fname = (filename or "").strip()
    ctype = (content_type or "application/octet-stream").lower().split(";")[0].strip()

    if not fname:
        return risks

    lower_name = fname.lower()
    p = Path(lower_name)
    ext = p.suffix.lower()

    if ext in RISKY_EXTENSIONS:
        risks.append(f"Extensión de riesgo detectada ({ext})")

    suffixes = [s.lower() for s in p.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in DOUBLE_EXT_SECOND_STAGE:
        risks.append(f"Posible doble extensión peligrosa ({''.join(suffixes[-2:])})")

    guessed_type, _ = mimetypes.guess_type(lower_name)
    is_xml_pair = lower_name.endswith(".xml") and ctype in {"text/xml", "application/xml"}
    if (
        guessed_type
        and not is_xml_pair
        and ctype not in {"application/octet-stream", guessed_type.lower()}
    ):
        if not (guessed_type.startswith("text/") and ctype == "text/plain"):
            risks.append(
                f"Discrepancia MIME/extensión: cabecera '{ctype}' vs esperado '{guessed_type}'"
            )

    if data.startswith(b"MZ"):
        risks.append("Firma binaria PE/MZ (ejecutable Windows)")
    elif data.startswith(b"\x7fELF"):
        risks.append("Firma binaria ELF (ejecutable Linux)")
    elif lower_name.endswith(".pdf") and not data.startswith(b"%PDF-"):
        risks.append("Archivo con extensión .pdf sin cabecera %PDF-")
    elif lower_name.endswith(".xml") or ctype in {"text/xml", "application/xml"}:
        risks.extend(analyze_xml_content(fname, data))

    return risks


def _run_cli_tool(cmd: list[str], timeout: int = 15, max_chars: int = 2500) -> ToolInspectionResult:
    tool_name = cmd[0]
    if shutil.which(tool_name) is None:
        return ToolInspectionResult(
            tool=tool_name,
            available=False,
            returncode=None,
            output="No instalada en el sistema",
        )

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
        if len(combined) > max_chars:
            combined = combined[:max_chars] + "\n... [salida truncada]"
        return ToolInspectionResult(
            tool=tool_name,
            available=True,
            returncode=proc.returncode,
            output=combined or "(sin salida)",
        )
    except subprocess.TimeoutExpired:
        return ToolInspectionResult(
            tool=tool_name,
            available=True,
            returncode=None,
            output=f"Tiempo de espera agotado ({timeout}s)",
        )
    except Exception as exc:
        return ToolInspectionResult(
            tool=tool_name,
            available=True,
            returncode=None,
            output=f"Error al ejecutar {tool_name}: {exc}",
        )


def inspect_attachment_with_kali_tools(
    filename: str, content_type: str, data: bytes, risks: list[str]
) -> tuple[list[ToolInspectionResult], list[str]]:
    """Ejecuta herramientas de inspección disponibles en Kali según extensión/MIME."""
    results: list[ToolInspectionResult] = []
    extra_risks: list[str] = []

    lower_name = (filename or "").lower()
    ext = Path(lower_name).suffix.lower()
    ctype = (content_type or "").lower().split(";")[0].strip()

    with tempfile.TemporaryDirectory(prefix="eml_att_inspect_") as tmp_dir:
        sample_path = Path(tmp_dir) / _temp_probe_name(filename)
        sample_path.write_bytes(data)

        results.append(_run_cli_tool(["file", "-b", str(sample_path)]))
        results.append(_run_cli_tool(["exiftool", str(sample_path)]))

        if ext == ".pdf" or ctype == "application/pdf" or data.startswith(b"%PDF-"):
            pdfid_res = _run_cli_tool(["pdfid", str(sample_path)])
            results.append(pdfid_res)
            results.append(_run_cli_tool(["pdfinfo", str(sample_path)]))

            if pdfid_res.available and pdfid_res.output:
                suspicious_pdf_tokens = re.findall(
                    r"(?mi)^\s*(/JS|/JavaScript|/OpenAction|/AA|/Launch|/EmbeddedFile|/RichMedia|/XFA)\s+([1-9]\d*)",
                    pdfid_res.output,
                )
                if suspicious_pdf_tokens:
                    joined_toks = ", ".join(f"{k}={v}" for k, v in suspicious_pdf_tokens)
                    extra_risks.append(f"pdfid detectó elementos activos/embebidos: {joined_toks}")

        office_or_archive_exts = {
            ".doc", ".docx", ".docm", ".dotm",
            ".xls", ".xlsx", ".xlsm", ".xltm", ".xlam",
            ".ppt", ".pptx", ".pptm", ".potm", ".ppam",
            ".zip", ".7z", ".rar", ".iso", ".jar",
        }
        if ext in office_or_archive_exts:
            results.append(_run_cli_tool(["unzip", "-l", str(sample_path)]))
            results.append(_run_cli_tool(["7z", "l", str(sample_path)]))
            olevba_res = _run_cli_tool(["olevba", str(sample_path)])
            results.append(olevba_res)
            if olevba_res.available and re.search(
                r"(?i)\b(autoopen|document_open|shell|powershell|wscript|createobject)\b",
                olevba_res.output,
            ):
                extra_risks.append("olevba detectó indicadores de macros o ejecución en documento")

        if risks or ext in RISKY_EXTENSIONS or data.startswith((b"MZ", b"\x7fELF")):
            results.append(_run_cli_tool(["strings", "-n", "6", str(sample_path)], max_chars=1800))
            results.append(_run_cli_tool(["binwalk", str(sample_path)], max_chars=1800))

    return results, extra_risks


def decode_part_payload(part: Any, errors_list: list[str], label: str) -> bytes:
    try:
        payload = part.get_payload(decode=True)
        if payload is not None:
            return payload
    except Exception as exc:
        errors_list.append(f"Error decodificando payload en {label}: {exc}")

    raw_payload = part.get_payload(decode=False)
    if isinstance(raw_payload, bytes):
        return raw_payload
    if isinstance(raw_payload, str):
        for enc in ("utf-8", "latin-1", "cp1252"):
            try:
                return raw_payload.encode(enc, errors="replace")
            except Exception:
                continue
    return b""


def bytes_to_text(
    data: bytes, charset_hint: str | None, errors_list: list[str], label: str
) -> str:
    encodings: list[str] = []
    if charset_hint:
        encodings.append(charset_hint)
    encodings.extend(["utf-8", "cp1252", "iso-8859-1", "latin-1"])

    for enc in encodings:
        try:
            return data.decode(enc)
        except Exception:
            continue

    errors_list.append(f"Decodificación de texto con reemplazo aplicada en {label}")
    return data.decode("utf-8", errors="replace")


def sanitize_html_for_offline_view(
    raw_html: str,
    cid_data_uris: dict[str, str],
) -> str:
    """Genera un fragmento HTML seguro para inspección offline sin red ni scripts."""
    cleaned = re.sub(
        r"(?is)<(script|style|iframe|object|embed|form|noscript)\b[^>]*>.*?</\1>",
        "",
        raw_html,
    )
    cleaned = re.sub(
        r"(?is)<(script|iframe|object|embed|link|meta|base|input|button)\b[^>]*/?>",
        "",
        cleaned,
    )

    def _clean_tag(match: re.Match[str]) -> str:
        full_tag = match.group(0)
        tag_name_m = re.match(r"<\s*/?\s*([a-zA-Z0-9-]+)", full_tag)
        if not tag_name_m:
            return ""
        tag_name = tag_name_m.group(1).lower()
        if full_tag.startswith("</"):
            return f"</{tag_name}>"

        attr_pattern = re.compile(
            r"""([a-zA-Z0-9:-]+)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
        )
        safe_attrs: list[str] = []
        first = True
        for m in attr_pattern.finditer(full_tag):
            if first:
                first = False
                continue
            name = (m.group(1) or "").lower()
            val = (
                m.group(2)
                if m.group(2) is not None
                else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
            )
            if name.startswith("on") or name == "style":
                continue
            if name == "href":
                safe_attrs.append('href="#blocked-link"')
                safe_attrs.append('data-blocked-href="true"')
            elif name == "src":
                v_strip = val.strip()
                if v_strip.lower().startswith("cid:"):
                    cid_key = v_strip[4:].strip("<>").lower()
                    if cid_key in cid_data_uris:
                        safe_attrs.append(
                            f'src="{html.escape(cid_data_uris[cid_key], quote=True)}"'
                        )
                    else:
                        safe_attrs.append('alt="[CID no encontrado]"')
                else:
                    safe_attrs.append('data-blocked-src="true"')
            elif name in {
                "alt", "title", "width", "height", "border", "cellpadding", "cellspacing", "align"
            }:
                safe_attrs.append(f'{name}="{html.escape(val, quote=True)}"')

        attrs_str = (" " + " ".join(safe_attrs)) if safe_attrs else ""
        self_close = " /" if full_tag.rstrip().endswith("/>") else ""
        return f"<{tag_name}{attrs_str}{self_close}>"

    return re.sub(r"<[^>]+>", _clean_tag, cleaned)


def _matches_extension_filter(filename: str, allowed_exts: set[str] | None) -> bool:
    if not allowed_exts:
        return True
    ext = Path(filename or "").suffix.lower().lstrip(".")
    return ext in allowed_exts


def analyze_eml_file(
    eml_path: Path,
    allowed_exts: set[str] | None = None,
    known_domains: list[str] | None = None,
) -> EmailAnalysis:
    errors: list[str] = []
    raw_bytes = eml_path.read_bytes()
    eml_sha256, eml_md5 = compute_hashes(raw_bytes)

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    def _get_header(name: str) -> str:
        val = msg.get(name)
        return str(val).strip() if val is not None else ""

    from_hdr = _get_header("From")
    to_hdr = _get_header("To")
    cc_hdr = _get_header("Cc")
    reply_to_hdr = _get_header("Reply-To")
    return_path_hdr = _get_header("Return-Path")
    subject_hdr = _get_header("Subject")
    date_hdr = _get_header("Date")
    msg_id_hdr = _get_header("Message-ID")

    parsed_date_iso = ""
    if date_hdr:
        try:
            parsed_date_iso = parsedate_to_datetime(date_hdr).isoformat()
        except Exception:
            parsed_date_iso = ""

    auth_raw_list = [str(v) for v in msg.get_all("Authentication-Results", [])]
    auth_parsed = parse_auth_results(msg)

    received_raw_list = [str(v) for v in msg.get_all("Received", [])]
    received_hops, received_ips = parse_received_hops(received_raw_list)

    headers_dict: dict[str, Any] = {
        "From": from_hdr,
        "To": to_hdr,
        "Cc": cc_hdr,
        "Reply-To": reply_to_hdr,
        "Return-Path": return_path_hdr,
        "Subject": subject_hdr,
        "Date": date_hdr,
        "Date_ISO": parsed_date_iso,
        "Message-ID": msg_id_hdr,
        "Authentication-Results_raw": auth_raw_list,
        "Authentication": auth_parsed,
    }

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    cid_data_uris: dict[str, str] = {}
    used_safe_names: set[str] = set()

    def _unique_safe_name(raw_name: str, fallback: str) -> str:
        base = sanitize_filename(raw_name, fallback)
        if base.lower() not in used_safe_names:
            used_safe_names.add(base.lower())
            return base
        p = Path(base)
        idx_c = 1
        while True:
            cand = f"{p.stem}_{idx_c}{p.suffix}"
            if cand.lower() not in used_safe_names:
                used_safe_names.add(cand.lower())
                return cand
            idx_c += 1

    def _process_attachment(display_name: str, ctype: str, disposition: str, content_id: str, part_bytes: bytes, p_sha256: str, p_md5: str) -> None:
        if not _matches_extension_filter(display_name, allowed_exts):
            return
        safe_name = _unique_safe_name(display_name, "adjunto.bin")
        risks = analyze_attachment_risks(display_name, ctype, part_bytes)
        inspections, extra_risks = inspect_attachment_with_kali_tools(
            display_name, ctype, part_bytes, risks
        )
        risks.extend(extra_risks)
        attachments.append(
            AttachmentInfo(
                filename=display_name,
                safe_filename=safe_name,
                content_type=ctype,
                disposition=disposition,
                content_id=content_id,
                size_bytes=len(part_bytes),
                sha256=p_sha256,
                md5=p_md5,
                raw_bytes=part_bytes,
                risks=risks,
                tool_inspections=inspections,
            )
        )

    parts = list(msg.walk()) if msg.is_multipart() else [msg]

    for idx, part in enumerate(parts):
        if part.is_multipart():
            continue

        ctype = (part.get_content_type() or "application/octet-stream").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename() or ""
        content_id = (part.get("Content-ID") or "").strip().strip("<>")
        part_bytes = decode_part_payload(part, errors, f"parte #{idx} ({ctype})")
        p_sha256, p_md5 = compute_hashes(part_bytes)
        charset = part.get_content_charset()

        is_attachment = disposition == "attachment" or bool(filename)

        if content_id and ctype in {
            "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp"
        }:
            if len(part_bytes) <= 3 * 1024 * 1024:
                b64 = base64.b64encode(part_bytes).decode("ascii")
                cid_data_uris[content_id.lower()] = f"data:{ctype};base64,{b64}"

        if is_attachment:
            _process_attachment(
                display_name=filename or f"adjunto_{idx}",
                ctype=ctype,
                disposition=disposition or "inline",
                content_id=content_id,
                part_bytes=part_bytes,
                p_sha256=p_sha256,
                p_md5=p_md5,
            )
        elif ctype == "text/plain":
            text_parts.append(bytes_to_text(part_bytes, charset, errors, f"text/plain #{idx}"))
        elif ctype == "text/html":
            html_parts.append(bytes_to_text(part_bytes, charset, errors, f"text/html #{idx}"))
        elif ctype.startswith("message/"):
            text_parts.append(bytes_to_text(part_bytes, charset, errors, f"{ctype} #{idx}"))
        else:
            if filename or disposition == "inline":
                _process_attachment(
                    display_name=filename or f"parte_{idx}",
                    ctype=ctype,
                    disposition=disposition or "other",
                    content_id=content_id,
                    part_bytes=part_bytes,
                    p_sha256=p_sha256,
                    p_md5=p_md5,
                )

    combined_text = "\n\n".join(text_parts).strip()
    combined_html = "\n\n".join(html_parts).strip()

    html_analyzer = SafeHtmlAnalyzer()
    if combined_html:
        try:
            html_analyzer.feed(combined_html)
            html_analyzer.close()
        except Exception as exc:
            errors.append(f"Error analizando HTML: {exc}")

    all_urls: list[str] = []
    seen_urls: set[str] = set()

    def _add_url(u: str) -> None:
        unescaped = html.unescape(u or "").strip().rstrip(".,;\"'")
        if unescaped and unescaped not in seen_urls:
            seen_urls.add(unescaped)
            all_urls.append(unescaped)

    for link in html_analyzer.links:
        if link.href.lower().startswith(("http://", "https://")):
            _add_url(link.href)

    for corpus in (combined_text, combined_html):
        for m in URL_REGEX.findall(corpus):
            _add_url(m)

    all_domains: list[str] = []
    seen_domains: set[str] = set()

    def _add_domain(d: str) -> None:
        d_clean = d.lower().strip(".")
        if d_clean and not is_valid_ipv4_or_v6(d_clean) and d_clean not in seen_domains:
            seen_domains.add(d_clean)
            all_domains.append(d_clean)

    addr_tuples = getaddresses(
        [h for h in (from_hdr, to_hdr, cc_hdr, reply_to_hdr, return_path_hdr) if h]
    )
    from_domains: list[str] = []
    reply_domains: list[str] = []
    return_domains: list[str] = []

    for _, addr in addr_tuples:
        if "@" in addr:
            _add_domain(addr.rsplit("@", 1)[1].lower().strip("."))

    for _, addr in getaddresses([from_hdr] if from_hdr else []):
        if "@" in addr:
            d = addr.rsplit("@", 1)[1].lower().strip(".")
            if d not in from_domains:
                from_domains.append(d)

    for _, addr in getaddresses([reply_to_hdr] if reply_to_hdr else []):
        if "@" in addr:
            d = addr.rsplit("@", 1)[1].lower().strip(".")
            if d not in reply_domains:
                reply_domains.append(d)

    for _, addr in getaddresses([return_path_hdr] if return_path_hdr else []):
        if "@" in addr:
            d = addr.rsplit("@", 1)[1].lower().strip(".")
            if d not in return_domains:
                return_domains.append(d)

    for u in all_urls:
        host = (urlparse(u).hostname or "").lower().strip(".")
        if host:
            _add_domain(host)

    for d in extract_domains_from_text(subject_hdr):
        _add_domain(d)

    punycode_domains = [d for d in all_domains if d.startswith("xn--") or ".xn--" in d]
    lookalike_domains = detect_lookalike_domains(all_domains, known_domains or [])

    findings: list[Finding] = []

    if from_domains and reply_domains and set(from_domains) != set(reply_domains):
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Cabeceras / Suplantación",
                description=(
                    f"Discrepancia de dominio entre From ({', '.join(from_domains)}) "
                    f"y Reply-To ({', '.join(reply_domains)})."
                ),
            )
        )

    if from_domains and return_domains and set(from_domains) != set(return_domains):
        findings.append(
            Finding(
                severity="LOW",
                category="Cabeceras / Enrutamiento",
                description=(
                    f"Discrepancia entre dominio From ({', '.join(from_domains)}) "
                    f"y Return-Path ({', '.join(return_domains)})."
                ),
            )
        )

    for mech in ("spf", "dkim", "dmarc"):
        vals = [v.lower() for v in auth_parsed[mech]]
        if any(v.startswith(("fail", "softfail", "temperror", "permerror")) for v in vals):
            sev = "HIGH" if mech == "dmarc" else "MEDIUM"
            findings.append(
                Finding(
                    severity=sev,
                    category="Autenticación de correo",
                    description=f"Resultado adverso en {mech.upper()}: {', '.join(auth_parsed[mech])}.",
                )
            )

    if punycode_domains:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Dominios / Homógrafos",
                description=f"Dominios Punycode (IDN) detectados: {', '.join(punycode_domains)}.",
            )
        )

    if lookalike_domains:
        details = "; ".join(f"{item['domain']} ({item['reason']})" for item in lookalike_domains)
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Dominios / Posible Lookalike",
                description=f"Dominios similares a conocidos detectados: {details}.",
            )
        )

    for att in attachments:
        if att.risks:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="Adjuntos",
                    description=(
                        f"Adjunto '{att.filename}' ({att.sha256[:12]}...): {'; '.join(att.risks)}."
                    ),
                )
            )

    if html_analyzer.script_count > 0:
        findings.append(
            Finding(
                severity="HIGH",
                category="HTML / Código activo",
                description=f"Se detectaron {html_analyzer.script_count} etiqueta(s) <script> en el cuerpo HTML.",
            )
        )

    if html_analyzer.event_handlers:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="HTML / Código activo",
                description=(
                    f"Eventos HTML inline detectados ({len(html_analyzer.event_handlers)}): "
                    f"{', '.join(html_analyzer.event_handlers[:8])}."
                ),
            )
        )

    if html_analyzer.dangerous_schemes:
        findings.append(
            Finding(
                severity="HIGH",
                category="HTML / Esquemas peligrosos",
                description=(
                    f"Esquemas URI peligrosos detectados: "
                    f"{', '.join(html_analyzer.dangerous_schemes[:6])}."
                ),
            )
        )

    if html_analyzer.has_forms or html_analyzer.has_password_inputs:
        sev = "HIGH" if html_analyzer.has_password_inputs else "MEDIUM"
        detail = (
            "incluye campo de contraseña (<input type='password'>)"
            if html_analyzer.has_password_inputs
            else "contiene formulario <form>"
        )
        findings.append(
            Finding(
                severity=sev,
                category="Phishing / Captura de credenciales",
                description=f"El cuerpo HTML {detail}.",
            )
        )

    mismatch_links = [lk for lk in html_analyzer.links if lk.text_domain_mismatch]
    if mismatch_links:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="Phishing / Enlaces engañosos",
                description=f"{len(mismatch_links)} enlace(s) muestran un dominio en el texto distinto al destino href.",
            )
        )

    ip_links = [lk for lk in html_analyzer.links if lk.is_ip_literal]
    if ip_links:
        findings.append(
            Finding(
                severity="MEDIUM",
                category="URLs / IP directa",
                description=f"{len(ip_links)} enlace(s) apuntan directamente a una dirección IP.",
            )
        )

    short_links = [lk for lk in html_analyzer.links if lk.is_shortener]
    if short_links:
        findings.append(
            Finding(
                severity="LOW",
                category="URLs / Acortadores",
                description=f"{len(short_links)} enlace(s) utilizan servicios acortadores de URL.",
            )
        )

    html_findings = HtmlFindings(
        has_scripts=html_analyzer.script_count > 0,
        script_count=html_analyzer.script_count,
        event_handlers=html_analyzer.event_handlers,
        dangerous_schemes=html_analyzer.dangerous_schemes,
        has_forms=html_analyzer.has_forms,
        has_password_inputs=html_analyzer.has_password_inputs,
        links=html_analyzer.links,
        extracted_urls=all_urls,
    )

    sanitized_html = (
        sanitize_html_for_offline_view(combined_html, cid_data_uris) if combined_html else ""
    )

    return EmailAnalysis(
        source_file=str(eml_path),
        eml_size_bytes=len(raw_bytes),
        eml_sha256=eml_sha256,
        eml_md5=eml_md5,
        headers=headers_dict,
        received_hops=received_hops,
        received_ips=received_ips,
        domains=all_domains,
        punycode_domains=punycode_domains,
        lookalike_domains=lookalike_domains,
        urls=all_urls,
        attachments=attachments,
        html_findings=html_findings,
        text_body=combined_text,
        sanitized_html_body=sanitized_html,
        findings=findings,
        errors=errors,
    )


def get_max_severity(analysis: EmailAnalysis) -> str:
    sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    max_sev = "NONE"
    max_score = 0
    for f in analysis.findings:
        sc = sev_order.get(f.severity.upper(), 0)
        if sc > max_score:
            max_score = sc
            max_sev = f.severity.upper()
    return max_sev


def render_raw_links_txt(analysis: EmailAnalysis) -> str:
    if not analysis.urls:
        return "# No se detectaron enlaces en el correo.\n"
    return "\n".join(analysis.urls) + "\n"


def render_resumen_json(analysis: EmailAnalysis, defang: bool = True) -> str:
    payload = {
        "tool_version": __version__,
        "source_file": analysis.source_file,
        "eml_size_bytes": analysis.eml_size_bytes,
        "eml_sha256": analysis.eml_sha256,
        "eml_md5": analysis.eml_md5,
        "max_severity": get_max_severity(analysis),
        "findings_count": len(analysis.findings),
        "findings": [
            {
                "severity": f.severity,
                "category": f.category,
                "description": defang_text_block(f.description, defang),
            }
            for f in analysis.findings
        ],
        "headers": {
            "From": defang_text_block(str(analysis.headers.get("From", "")), defang),
            "To": defang_text_block(str(analysis.headers.get("To", "")), defang),
            "Cc": defang_text_block(str(analysis.headers.get("Cc", "")), defang),
            "Reply-To": defang_text_block(str(analysis.headers.get("Reply-To", "")), defang),
            "Return-Path": defang_text_block(str(analysis.headers.get("Return-Path", "")), defang),
            "Subject": analysis.headers.get("Subject", ""),
            "Date": analysis.headers.get("Date", ""),
            "Message-ID": analysis.headers.get("Message-ID", ""),
            "Authentication": analysis.headers.get("Authentication", {}),
        },
        "ips": [defang_value(ip, defang) for ip in analysis.received_ips],
        "domains": [defang_value(d, defang) for d in analysis.domains],
        "punycode_domains": [defang_value(d, defang) for d in analysis.punycode_domains],
        "lookalike_domains": analysis.lookalike_domains,
        "urls_defanged": [defang_text_block(u, defang) for u in analysis.urls],
        "urls_raw": list(analysis.urls),
        "attachments": [
            {
                "filename": a.filename,
                "saved_as": f"adjuntos/{a.safe_filename}",
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
                "md5": a.md5,
                "risks": a.risks,
            }
            for a in analysis.attachments
        ],
        "errors": analysis.errors,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_report_txt(analysis: EmailAnalysis, defang: bool = True) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append(f"REPORTE DE ANÁLISIS ESTÁTICO Y TRIAJE DE CORREO (.EML) [v{__version__}]")
    lines.append("=" * 78)
    lines.append(f"Archivo origen : {analysis.source_file}")
    lines.append(f"Tamaño .eml    : {analysis.eml_size_bytes} bytes")
    lines.append(f"SHA256 (.eml)  : {analysis.eml_sha256}")
    lines.append(f"MD5 (.eml)     : {analysis.eml_md5}")
    lines.append(f"Defang activo  : {'Sí' if defang else 'No'}")
    lines.append("")

    lines.append("-" * 78)
    lines.append("1. RESUMEN EJECUTIVO")
    lines.append("-" * 78)
    lines.append(f"Severidad máxima observada : {get_max_severity(analysis)}")
    lines.append(f"Total de hallazgos         : {len(analysis.findings)}")
    lines.append(f"Adjuntos detectados        : {len(analysis.attachments)}")
    lines.append(f"URLs únicas extraídas       : {len(analysis.urls)}")
    lines.append(f"Dominios únicos extraídos  : {len(analysis.domains)}")
    lines.append(f"Dominios lookalike         : {len(analysis.lookalike_domains)}")
    lines.append(f"IPs en cabeceras Received  : {len(analysis.received_ips)}")
    lines.append("")

    lines.append("-" * 78)
    lines.append("2. HALLAZGOS Y HEURÍSTICAS")
    lines.append("-" * 78)
    if analysis.findings:
        for i, f in enumerate(analysis.findings, start=1):
            desc = defang_text_block(f.description, defang)
            lines.append(f"[{i}] [{f.severity}] {f.category}: {desc}")
    else:
        lines.append("No se detectaron alertas heurísticas relevantes.")
    lines.append("")

    lines.append("-" * 78)
    lines.append("3. CABECERAS Y AUTENTICACIÓN")
    lines.append("-" * 78)
    for k in ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID"):
        val = str(analysis.headers.get(k, ""))
        if k in {"From", "To", "Cc", "Reply-To", "Return-Path"}:
            val = defang_text_block(val, defang)
        lines.append(f"{k:14}: {val}")

    auth = analysis.headers.get("Authentication", {})
    lines.append(
        "Auth-Results  : "
        f"SPF={', '.join(auth.get('spf', [])) or 'N/A'} | "
        f"DKIM={', '.join(auth.get('dkim', [])) or 'N/A'} | "
        f"DMARC={', '.join(auth.get('dmarc', [])) or 'N/A'}"
    )
    lines.append("")

    lines.append("-" * 78)
    lines.append("4. RECORRIDO RECEIVED E IPS")
    lines.append("-" * 78)
    if analysis.received_ips:
        def_ips = [defang_value(ip, defang) for ip in analysis.received_ips]
        lines.append(f"IPs extraídas en orden: {', '.join(def_ips)}")
    else:
        lines.append("No se extrajeron direcciones IP de cabeceras Received.")
    for hop in analysis.received_hops:
        hop_ips = ", ".join(defang_value(ip, defang) for ip in hop.ips) or "N/A"
        lines.append(
            f"  Salto #{hop.index}: from={defang_text_block(hop.from_host, defang) or 'N/A'} "
            f"| by={defang_text_block(hop.by_host, defang) or 'N/A'} "
            f"| IPs=[{hop_ips}] | fecha={hop.timestamp or 'N/A'}"
        )
    lines.append("")

    lines.append("-" * 78)
    lines.append("5. DOMINIOS Y URLS")
    lines.append("-" * 78)
    if analysis.domains:
        lines.append("Dominios:")
        for d in analysis.domains:
            tag = " [PUNYCODE]" if d in analysis.punycode_domains else ""
            lines.append(f"  - {defang_value(d, defang)}{tag}")
    else:
        lines.append("Dominios: Ninguno")

    if analysis.lookalike_domains:
        lines.append("Dominios similares a conocidos (lookalike):")
        for item in analysis.lookalike_domains:
            lines.append(
                f"  - {defang_value(item['domain'], defang)} -> {defang_value(item['similar_to'], defang)} ({item['reason']})"
            )

    if analysis.urls:
        lines.append("URLs (ver también enlaces_raw.txt con URLs originales):")
        for u in analysis.urls:
            lines.append(f"  - {defang_text_block(u, defang)}")
    else:
        lines.append("URLs: Ninguna")
    lines.append("")

    lines.append("-" * 78)
    lines.append("6. ADJUNTOS E INSPECCIÓN CON HERRAMIENTAS")
    lines.append("-" * 78)
    if analysis.attachments:
        for att in analysis.attachments:
            lines.append(f"  - Nombre original: {att.filename}")
            lines.append(f"    Guardado en    : adjuntos/{att.safe_filename}")
            lines.append(f"    Tipo MIME      : {att.content_type} ({att.disposition})")
            lines.append(f"    Tamaño         : {att.size_bytes} bytes")
            lines.append(f"    SHA256         : {att.sha256}")
            lines.append(f"    MD5            : {att.md5}")
            if att.risks:
                lines.append(f"    Riesgos        : {'; '.join(att.risks)}")
            for insp in att.tool_inspections:
                status = "no instalada" if not insp.available else f"rc={insp.returncode}"
                lines.append(f"    [{insp.tool} ({status})]:")
                for out_line in insp.output.splitlines():
                    lines.append(f"      {out_line}")
    else:
        lines.append("No se detectaron adjuntos.")

    if analysis.errors:
        lines.append("")
        lines.append("-" * 78)
        lines.append("7. ADVERTENCIAS / ERRORES DE PARSEO")
        lines.append("-" * 78)
        for err in analysis.errors:
            lines.append(f"  - {err}")

    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def render_vista_html(analysis: EmailAnalysis, defang: bool = True) -> str:
    subj = html.escape(analysis.headers.get("Subject") or "(Sin asunto)")
    frm = html.escape(defang_text_block(analysis.headers.get("From") or "", defang))
    to_h = html.escape(defang_text_block(analysis.headers.get("To") or "", defang))
    cc_h = html.escape(defang_text_block(analysis.headers.get("Cc") or "", defang))
    rep_h = html.escape(defang_text_block(analysis.headers.get("Reply-To") or "", defang))
    ret_h = html.escape(defang_text_block(analysis.headers.get("Return-Path") or "", defang))
    dt_h = html.escape(analysis.headers.get("Date") or "")
    mid_h = html.escape(analysis.headers.get("Message-ID") or "")

    findings_items = ""
    if analysis.findings:
        for f in analysis.findings:
            sev = html.escape(f.severity)
            cat = html.escape(f.category)
            desc = html.escape(defang_text_block(f.description, defang))
            findings_items += f"<li><strong>[{sev}] {cat}:</strong> {desc}</li>\n"
    else:
        findings_items = "<li>Sin hallazgos críticos o heurísticos registrados.</li>\n"

    att_rows = ""
    if analysis.attachments:
        for att in analysis.attachments:
            r_txt = html.escape("; ".join(att.risks) if att.risks else "Sin alertas")
            att_rows += (
                "<tr>"
                f"<td>{html.escape(att.filename)}<br><small><code>adjuntos/{html.escape(att.safe_filename)}</code></small></td>"
                f"<td>{html.escape(att.content_type)}</td>"
                f"<td>{att.size_bytes}</td>"
                f"<td><code>{html.escape(att.sha256)}</code></td>"
                f"<td>{r_txt}</td>"
                "</tr>\n"
            )
    else:
        att_rows = '<tr><td colspan="5">No hay adjuntos.</td></tr>\n'

    if analysis.sanitized_html_body:
        safe_html_body = defang_html_text_nodes(analysis.sanitized_html_body, enabled=defang)
        body_section = (
            '<div class="box body-preview">'
            "<h2>Cuerpo HTML neutralizado (inspección offline)</h2>"
            '<p class="notice">Los enlaces y scripts remotos están bloqueados. '
            "Solo se permiten imágenes embebidas locales (<code>cid:</code>) convertidas a <code>data:</code>.</p>"
            f'<div class="mail-rendered">{safe_html_body}</div>'
            "</div>"
        )
    else:
        safe_txt = html.escape(defang_text_block(analysis.text_body or "(Sin cuerpo de texto)", defang))
        body_section = (
            '<div class="box body-preview">'
            "<h2>Cuerpo en texto plano</h2>"
            f"<pre>{safe_txt}</pre>"
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>Vista segura - {subj}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #f4f6f9; color: #1f2937; margin: 24px; line-height: 1.5; }}
  .container {{ max-width: 980px; margin: 0 auto; }}
  .box {{ background: #ffffff; border: 1px solid #d1d5db; border-radius: 6px; padding: 16px 20px; margin-bottom: 18px; }}
  h1 {{ margin-top: 0; font-size: 20px; color: #111827; }}
  h2 {{ margin-top: 0; font-size: 16px; color: #1f2937; border-bottom: 1px solid #e5e7eb; padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 8px; text-align: left; word-break: break-word; }}
  th {{ background: #f9fafb; }}
  pre {{ white-space: pre-wrap; word-break: break-word; background: #f9fafb; padding: 12px; border-radius: 4px; border: 1px solid #e5e7eb; }}
  .notice {{ font-size: 12px; color: #4b5563; background: #fef3c7; border: 1px solid #f59e0b; padding: 8px 10px; border-radius: 4px; }}
  .mail-rendered {{ border: 1px dashed #9ca3af; padding: 14px; border-radius: 4px; background: #ffffff; }}
  code {{ font-size: 12px; }}
</style>
</head>
<body>
<div class="container">
  <div class="box">
    <h1>Vista Offline de Correo: {subj}</h1>
    <p><strong>Archivo:</strong> {html.escape(analysis.source_file)}<br>
    <strong>SHA256 (.eml):</strong> <code>{html.escape(analysis.eml_sha256)}</code><br>
    <strong>Herramienta:</strong> eml-triage v{html.escape(__version__)}</p>
  </div>

  <div class="box">
    <h2>Cabeceras principales</h2>
    <table>
      <tr><th>From</th><td>{frm}</td></tr>
      <tr><th>To</th><td>{to_h}</td></tr>
      <tr><th>Cc</th><td>{cc_h}</td></tr>
      <tr><th>Reply-To</th><td>{rep_h}</td></tr>
      <tr><th>Return-Path</th><td>{ret_h}</td></tr>
      <tr><th>Date</th><td>{dt_h}</td></tr>
      <tr><th>Message-ID</th><td>{mid_h}</td></tr>
    </table>
  </div>

  <div class="box">
    <h2>Hallazgos de triaje</h2>
    <ul>
      {findings_items}
    </ul>
  </div>

  <div class="box">
    <h2>Adjuntos</h2>
    <table>
      <thead>
        <tr><th>Nombre</th><th>MIME</th><th>Bytes</th><th>SHA256</th><th>Observaciones</th></tr>
      </thead>
      <tbody>
        {att_rows}
      </tbody>
    </table>
  </div>

  {body_section}
</div>
</body>
</html>
"""


def collect_eml_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()

    for raw_t in targets:
        p = Path(raw_t).expanduser()
        if not p.exists():
            print(f"[!] Ruta no encontrada: {raw_t}", file=sys.stderr)
            continue
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() == ".eml":
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        files.append(child)

    return files


def _populate_bundle_tree(
    base_dir: Path,
    analysis: EmailAnalysis,
    report_txt: str,
    vista_html: str,
    raw_links_txt: str,
    resumen_json_str: str,
) -> None:
    (base_dir / "reporte_analisis.txt").write_text(report_txt, encoding="utf-8")
    (base_dir / "vista_correo.html").write_text(vista_html, encoding="utf-8")
    (base_dir / "enlaces_raw.txt").write_text(raw_links_txt, encoding="utf-8")
    (base_dir / "resumen.json").write_text(resumen_json_str, encoding="utf-8")

    adj_dir = base_dir / "adjuntos"
    adj_dir.mkdir(parents=True, exist_ok=True)
    for att in analysis.attachments:
        (adj_dir / att.safe_filename).write_bytes(att.raw_bytes)


def package_outputs(
    analysis: EmailAnalysis,
    report_txt: str,
    vista_html: str,
    raw_links_txt: str,
    resumen_json_str: str,
    output_dir: Path,
    archive_format: str,
    no_archive: bool,
) -> Path:
    stem = f"{Path(analysis.source_file).stem}_{analysis.eml_sha256[:10]}"
    sub_dir = output_dir.expanduser() / stem
    sub_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="eml_triage_") as tmp_dir:
        bundle_root = Path(tmp_dir) / stem
        bundle_root.mkdir(parents=True, exist_ok=True)
        _populate_bundle_tree(
            bundle_root, analysis, report_txt, vista_html, raw_links_txt, resumen_json_str
        )

        if no_archive:
            _populate_bundle_tree(
                sub_dir, analysis, report_txt, vista_html, raw_links_txt, resumen_json_str
            )
            return sub_dir

        if archive_format == "zip":
            archive_path = sub_dir / f"{stem}.zip"
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in sorted(bundle_root.rglob("*")):
                    if item.is_file():
                        zf.write(item, arcname=str(item.relative_to(bundle_root)))
            return archive_path

        archive_path = sub_dir / f"{stem}.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tf:
            for item in sorted(bundle_root.rglob("*")):
                if item.is_file():
                    tf.add(item, arcname=str(item.relative_to(bundle_root)))
        return archive_path


def _serialize_analysis_for_json(analysis: EmailAnalysis) -> dict[str, Any]:
    payload = asdict(analysis)
    payload.pop("sanitized_html_body", None)
    for att in payload.get("attachments", []):
        att.pop("raw_bytes", None)
    return payload


def format_iocs_payload(analysis: EmailAnalysis, defang: bool) -> dict[str, Any]:
    return {
        "file": analysis.source_file,
        "eml_hashes": {"sha256": analysis.eml_sha256, "md5": analysis.eml_md5},
        "ips": [defang_value(ip, defang) for ip in analysis.received_ips],
        "domains": [defang_value(d, defang) for d in analysis.domains],
        "lookalike_domains": analysis.lookalike_domains,
        "urls": [defang_text_block(u, defang) for u in analysis.urls],
        "raw_urls": list(analysis.urls),
        "attachments": [
            {
                "filename": a.filename,
                "saved_as": f"adjuntos/{a.safe_filename}",
                "sha256": a.sha256,
                "md5": a.md5,
                "risks": a.risks,
            }
            for a in analysis.attachments
        ],
    }


def format_headers_payload(analysis: EmailAnalysis, defang: bool) -> dict[str, Any]:
    h = dict(analysis.headers)
    for k in ("From", "To", "Cc", "Reply-To", "Return-Path"):
        if isinstance(h.get(k), str):
            h[k] = defang_text_block(h[k], defang)
    return {
        "file": analysis.source_file,
        "headers": h,
        "received_hops": [
            {
                "index": hop.index,
                "from": defang_text_block(hop.from_host, defang),
                "by": defang_text_block(hop.by_host, defang),
                "ips": [defang_value(ip, defang) for ip in hop.ips],
                "timestamp": hop.timestamp,
            }
            for hop in analysis.received_hops
        ],
        "findings": [asdict(f) for f in analysis.findings],
    }


def _parse_ext_filter(raw_ext: str | None) -> set[str] | None:
    if not raw_ext:
        return None
    exts = {part.strip().lower().lstrip(".") for part in raw_ext.split(",") if part.strip()}
    return exts or None


def _parse_known_domains(raw_domains: str | None) -> list[str]:
    if not raw_domains:
        return []
    return [part.strip().lower().strip(".") for part in raw_domains.split(",") if part.strip()]


def _print_batch_summary(rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    print("=== Resumen de lote ===")
    print(f"{'Archivo':36} | {'Severidad':10} | {'Hallazgos':9} | {'Adjuntos':8} | {'Salida'}")
    print("-" * 105)
    for r in rows:
        fname = Path(r["file"]).name[:36]
        print(
            f"{fname:36} | {r['severity']:10} | {r['findings']:9} | {r['attachments']:8} | {r['output']}"
        )


def build_parser() -> argparse.ArgumentParser:
    intro_description = (
        "Herramienta CLI de análisis estático y triaje inicial seguro para archivos de correo (.eml).\n"
        "Extrae cabeceras, saltos Received, resultados SPF/DKIM/DMARC, IOCs, adjuntos y alertas HTML sin ejecutar código.\n"
        "Genera reportes, resumen JSON, enlaces raw, adjuntos inspeccionados y vistas HTML offline en Linux."
    )
    options_epilog = (
        "Opciones principales:\n"
        "  -o, --output DIR         Directorio base de salida; cada muestra crea su subcarpeta (por defecto: ./output)\n"
        "  --ext LISTA              Filtra adjuntos por extensión separada por comas (ej. pdf,xml)\n"
        "  --known-domains LISTA    Dominios legítimos para detectar lookalikes (ej. empresa.com,proveedor.com)\n"
        "  --format {tar.gz,zip}    Formato de compresión en modo triage (por defecto: tar.gz)\n"
        "  --no-archive             Guarda archivos sin comprimir dentro de la subcarpeta\n"
        "  --summary                Muestra un resumen tabular compacto al procesar lotes\n"
        "  --defang / --no-defang   Activa o desactiva la neutralización de IOCs (activo por defecto)\n"
        "  --json                   Emite salida estructurada en JSON por stdout\n"
        "  -V, --version            Muestra la versión de la herramienta\n\n"
        "Ejemplos:\n"
        "  eml-triage triage correo.eml -o ./resultados --ext pdf,xml\n"
        "  eml-triage triage ./muestras/ --summary\n"
        "  eml-triage iocs correo.eml --known-domains rentokil.com,grupoabsa.com"
    )

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "targets",
        nargs="+",
        help="Uno o más archivos .eml o directorios que contengan archivos .eml",
    )
    common.add_argument(
        "-o",
        "--output",
        default="./output",
        help="Directorio base de salida; cada muestra crea su subcarpeta (por defecto: ./output)",
    )
    common.add_argument(
        "--ext",
        default=None,
        help="Filtra adjuntos por extensión separada por comas (ej. pdf,xml)",
    )
    common.add_argument(
        "--known-domains",
        default=None,
        help="Lista de dominios conocidos separados por comas para detectar lookalikes",
    )
    common.add_argument(
        "--format",
        choices=["tar.gz", "zip"],
        default="tar.gz",
        help="Formato del archivo comprimido en modo triage (por defecto: tar.gz)",
    )
    common.add_argument(
        "--no-archive",
        action="store_true",
        help="No comprimir; deja reporte_analisis.txt, vista_correo.html, enlaces_raw.txt, resumen.json y adjuntos/",
    )
    common.add_argument(
        "--summary",
        action="store_true",
        help="Muestra un resumen tabular compacto por muestra al finalizar",
    )
    common.add_argument(
        "--defang",
        dest="defang",
        action="store_true",
        default=True,
        help="Neutraliza URLs, IPs y correos en salidas legibles (activado por defecto)",
    )
    common.add_argument(
        "--no-defang",
        dest="defang",
        action="store_false",
        help="Desactiva el defanging en salidas legibles",
    )
    common.add_argument(
        "--json",
        action="store_true",
        help="Emite salida estructurada en JSON por stdout",
    )

    parser = argparse.ArgumentParser(
        prog="eml-triage",
        description=intro_description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=options_epilog,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Muestra la versión de la herramienta",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "triage",
        parents=[common],
        description=intro_description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=options_epilog,
        help="Análisis completo + empaquetado de reporte, vista HTML, resumen.json, enlaces_raw.txt y adjuntos/",
    )
    subparsers.add_parser(
        "iocs",
        parents=[common],
        description=intro_description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=options_epilog,
        help="Extracción rápida de IPs, dominios, URLs y hashes",
    )
    subparsers.add_parser(
        "headers",
        parents=[common],
        description=intro_description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=options_epilog,
        help="Resumen de cabeceras, recorrido Received y autenticación (SPF/DKIM/DMARC)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    eml_files = collect_eml_files(args.targets)
    if not eml_files:
        print("[!] No se encontraron archivos .eml válidos para analizar.", file=sys.stderr)
        return 1

    allowed_exts = _parse_ext_filter(args.ext)
    known_domains = _parse_known_domains(args.known_domains)
    output_dir = Path(args.output)
    json_records: list[dict[str, Any]] = []
    summary_rows: list[dict[str, Any]] = []

    for eml_path in eml_files:
        try:
            analysis = analyze_eml_file(
                eml_path,
                allowed_exts=allowed_exts,
                known_domains=known_domains,
            )
        except Exception as exc:
            err_msg = f"[!] Error crítico procesando '{eml_path}': {exc}"
            if args.json:
                json_records.append({"file": str(eml_path), "error": str(exc)})
            else:
                print(err_msg, file=sys.stderr)
            continue

        if args.command == "triage":
            report_txt = render_report_txt(analysis, defang=args.defang)
            vista_html = render_vista_html(analysis, defang=args.defang)
            raw_links_txt = render_raw_links_txt(analysis)
            resumen_json_str = render_resumen_json(analysis, defang=args.defang)
            pkg_path = package_outputs(
                analysis=analysis,
                report_txt=report_txt,
                vista_html=vista_html,
                raw_links_txt=raw_links_txt,
                resumen_json_str=resumen_json_str,
                output_dir=output_dir,
                archive_format=args.format,
                no_archive=args.no_archive,
            )
            if args.json:
                payload = _serialize_analysis_for_json(analysis)
                payload["package_path"] = str(pkg_path)
                json_records.append(payload)
            else:
                print(f"[+] Analizado: {eml_path} -> Salida: {pkg_path}")
                summary_rows.append(
                    {
                        "file": str(eml_path),
                        "severity": get_max_severity(analysis),
                        "findings": len(analysis.findings),
                        "attachments": len(analysis.attachments),
                        "output": str(pkg_path),
                    }
                )

        elif args.command == "iocs":
            ioc_data = format_iocs_payload(analysis, defang=args.defang)
            if args.json:
                json_records.append(ioc_data)
            else:
                print(f"=== IOCs: {eml_path} (SHA256: {analysis.eml_sha256}) ===")
                print("IPs:", ", ".join(ioc_data["ips"]) or "Ninguna")
                print("Dominios:", ", ".join(ioc_data["domains"]) or "Ninguno")
                if ioc_data["lookalike_domains"]:
                    print(
                        "Lookalikes:",
                        ", ".join(
                            f"{x['domain']}~{x['similar_to']}" for x in ioc_data["lookalike_domains"]
                        ),
                    )
                print("URLs (raw):", ", ".join(ioc_data["raw_urls"]) or "Ninguna")
                for a in ioc_data["attachments"]:
                    print(
                        f"Adjunto: {a['filename']} ({a['saved_as']}) | "
                        f"SHA256={a['sha256']} | MD5={a['md5']}"
                    )
                print()
                summary_rows.append(
                    {
                        "file": str(eml_path),
                        "severity": get_max_severity(analysis),
                        "findings": len(analysis.findings),
                        "attachments": len(analysis.attachments),
                        "output": "stdout",
                    }
                )

        elif args.command == "headers":
            hdr_data = format_headers_payload(analysis, defang=args.defang)
            if args.json:
                json_records.append(hdr_data)
            else:
                h = hdr_data["headers"]
                print(f"=== Cabeceras: {eml_path} ===")
                for k in ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID"):
                    print(f"  {k}: {h.get(k, '')}")
                auth = h.get("Authentication", {})
                print(
                    f"  Auth: SPF={auth.get('spf')} | DKIM={auth.get('dkim')} | DMARC={auth.get('dmarc')}"
                )
                for hop in hdr_data["received_hops"]:
                    print(f"  Hop #{hop['index']}: from={hop['from']} -> by={hop['by']} | IPs={hop['ips']}")
                print()
                summary_rows.append(
                    {
                        "file": str(eml_path),
                        "severity": get_max_severity(analysis),
                        "findings": len(analysis.findings),
                        "attachments": len(analysis.attachments),
                        "output": "stdout",
                    }
                )

    if args.json:
        print(json.dumps(json_records, indent=2, ensure_ascii=False))
    elif args.summary:
        _print_batch_summary(summary_rows)

    return 0


if __name__ == "__main__":
    sys.exit(main())
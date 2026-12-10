"""Fetch and chunk OWASP knowledge from an explicit official-domain allow-list.

No user logs or application records are ingested into the document collection.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup

ALLOWED_HOSTS = {"cheatsheetseries.owasp.org", "owasp.org"}
MAX_BYTES = 2_000_000
TIMEOUT = (4, 12)

# Start with a small, curated set. Add sources only after reviewing their relevance.
DEFAULT_SOURCES = [
    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
    "https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
]

@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    source_url: str
    title: str
    section: str
    text: str

def validate_source_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Only HTTPS OWASP allow-listed hosts may be ingested.")
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("Credentials and non-standard ports are not allowed.")

def fetch_owasp_page(url: str) -> tuple[str, str]:
    validate_source_url(url)
    response = requests.get(
        url, timeout=TIMEOUT, allow_redirects=False,
        headers={"User-Agent": "CloudSentinel-OWASP-Knowledge-Ingest/1.0"},
        stream=True,
    )
    if response.is_redirect or response.status_code != 200:
        raise RuntimeError(f"Source fetch failed with HTTP {response.status_code}; redirects are disabled.")
    content_type = response.headers.get("Content-Type", "").lower()
    if "text/html" not in content_type:
        raise ValueError("OWASP source did not return HTML.")
    body = bytearray()
    for part in response.iter_content(65536):
        body.extend(part)
        if len(body) > MAX_BYTES:
            raise ValueError("Source exceeds the configured ingestion size limit.")
    soup = BeautifulSoup(bytes(body), "html.parser")
    for node in soup(["script", "style", "nav", "footer", "header", "form", "noscript"]):
        node.decompose()
    title = soup.title.get_text(" ", strip=True) if soup.title else url
    main = soup.find("main") or soup.find("article") or soup.body or soup
    return title[:240], str(main)

def chunk_html(url: str, title: str, html: str, max_chars: int = 1400, overlap: int = 180) -> list[Chunk]:
    soup = BeautifulSoup(html, "html.parser")
    chunks = []
    current_section = title
    buffer = []
    def flush():
        text = "\n".join(buffer).strip()
        if not text:
            return
        # Deterministic IDs make re-ingestion idempotent.
        digest = sha256((url + "\n" + current_section + "\n" + text).encode("utf-8")).hexdigest()[:24]
        chunks.append(Chunk(digest, url, title, current_section[:240], text[:max_chars * 2]))
    for element in soup.find_all(["h1", "h2", "h3", "h4", "p", "li", "pre", "blockquote"]):
        text = element.get_text(" ", strip=True)
        if not text:
            continue
        if element.name.startswith("h"):
            flush()
            buffer = []
            current_section = text
        else:
            buffer.append(text)
            joined = "\n".join(buffer)
            if len(joined) >= max_chars:
                # Split on paragraph boundaries; avoid cutting words.
                while len(joined) > max_chars:
                    piece = joined[:max_chars]
                    cut = piece.rfind(" ")
                    if cut < max_chars // 2:
                        cut = max_chars
                    part = piece[:cut].strip()
                    digest = sha256((url + "\n" + current_section + "\n" + part).encode()).hexdigest()[:24]
                    chunks.append(Chunk(digest, url, title, current_section[:240], part))
                    joined = joined[max(0, cut - overlap):].lstrip()
                buffer = [joined] if joined else []
    flush()
    return chunks

def load_source(url: str) -> list[Chunk]:
    title, html = fetch_owasp_page(url)
    return chunk_html(url, title, html)

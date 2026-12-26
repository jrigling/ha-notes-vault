"""Pictures and PDFs in notes, served to the Home Assistant frontend.

Administrators add files with an upload, from the editor's photo button or by
pasting or dropping one in. Uploads go to one attachments folder, like Obsidian's.

An assistant can't put a file in an action call, so the `create_upload` action
gives it a link to send one file to. The link is the whole credential: it works
once, for a few minutes, and can only add a picture or PDF, so no token has to be shared.

A browser can't put Home Assistant's token on an `<img>`, so each picture gets a
signed URL, the way camera snapshots do. The URLs are handed out only alongside a
note the viewer may read, and carry a key that only Notes Vault can make, so
signing an arbitrary path through Home Assistant's own `auth/sign_path` gets
nobody into the rest of the vault.
"""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import secrets
from datetime import timedelta
from urllib.parse import quote, unquote

from aiohttp import hdrs, web
from homeassistant.components.http import KEY_HASS_USER, HomeAssistantView
from homeassistant.components.http.auth import async_sign_path
from homeassistant.core import HomeAssistant, callback

from .const import IMAGE_URL, UPLOAD_URL
from .manager import (
    ATTACHMENT_SUFFIXES,
    DOCUMENT_SUFFIXES,
    NotesVault,
    loaded_manager,
)
from .vault import NotFoundError, VaultError, safe_name

#: How long a picture URL works. The note is fetched again when it's opened.
URL_LIFETIME = timedelta(hours=24)
#: Upper bound for one picture, so a stray video renamed .jpg can't exhaust memory.
MAX_IMAGE = 50 * 1024 * 1024
KEY_PARAM = "k"
#: Where uploads go, from the top of the vault.
ATTACHMENTS_FOLDER = "Attachments"
#: Upper bound for one upload. The editor shrinks photos to a few hundred KB first.
MAX_UPLOAD = 25 * 1024 * 1024

#: How long a link from `create_upload` waits for its picture.
TICKET_LIFETIME = timedelta(minutes=10)

#: What an upload has to start with to be a kind of file the vault takes.
_MAGIC = (
    (b"\xff\xd8\xff", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"%PDF-", ".pdf"),
)

_HEADERS = {
    # Embedded by notes only, never run: an SVG opened on its own gets no scripts.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "private, max-age=86400",
}
#: A PDF opens in its own tab. Browsers refuse to show one in a sandbox, and it needs
#: none: it's always sent as a PDF, so nothing in it runs as part of Home Assistant.
_DOCUMENT_HEADERS = {
    k: v for k, v in _HEADERS.items() if k != "Content-Security-Policy"
}


def _key(manager: NotesVault, path: str) -> str:
    return hmac.new(manager.image_key, path.encode(), hashlib.sha256).hexdigest()[:32]


@callback
def async_image_urls(
    hass: HomeAssistant, manager: NotesVault, images: dict[str, str]
) -> dict[str, str]:
    """Turn each embedded picture's vault path into a URL the current viewer can load."""
    return {
        target: async_sign_path(
            hass,
            f"{IMAGE_URL}/{quote(path)}?{KEY_PARAM}={_key(manager, path)}",
            URL_LIFETIME,
        )
        for target, path in images.items()
    }


class NotesVaultImageView(HomeAssistantView):
    """Serve one picture from the vault, given a URL from `async_image_urls`."""

    url = IMAGE_URL + "/{path:.+}"
    name = "api:notes_vault:image"
    requires_auth = True

    def __init__(self, hass: HomeAssistant) -> None:
        """Look the vault up per request, like the WebDAV view, to survive reloads."""
        self.hass = hass

    async def get(self, request: web.Request, path: str) -> web.Response:
        """Send the picture if the URL's key matches its path."""
        manager = loaded_manager(self.hass)
        if manager is None:
            return web.Response(status=404)
        try:
            path = manager.vault.normalize(path)
        except VaultError:
            return web.Response(status=404)
        given = request.query.get(KEY_PARAM, "")
        if not hmac.compare_digest(given, _key(manager, path)):
            return web.Response(status=403)
        suffix = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        if f".{suffix}" not in ATTACHMENT_SUFFIXES:
            return web.Response(status=404)
        try:
            info = await self.hass.async_add_executor_job(manager.vault.stat, path)
            if info.is_dir:
                return web.Response(status=404)
            if info.size > MAX_IMAGE:
                return web.Response(status=413)
            body = await self.hass.async_add_executor_job(
                manager.vault.read_bytes, path
            )
        except (NotFoundError, VaultError):
            return web.Response(status=404)
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if suffix == "avif":
            ctype = "image/avif"
        headers = _HEADERS
        if f".{suffix}" in DOCUMENT_SUFFIXES:
            headers, ctype = _DOCUMENT_HEADERS, "application/pdf"
        return web.Response(body=body, headers={**headers, hdrs.CONTENT_TYPE: ctype})


def _upload_suffix(head: bytes) -> str | None:
    """Return the file extension an upload's first bytes say it is, if any."""
    for magic, suffix in _MAGIC:
        if head.startswith(magic):
            return suffix
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    return None


def _free_path(manager: NotesVault, stem: str, suffix: str) -> str:
    """Pick a name in the attachments folder that isn't taken. Runs in the executor."""
    candidate, n = f"{stem}{suffix}", 1
    while manager.vault.exists(f"{ATTACHMENTS_FOLDER}/{candidate}"):
        n += 1
        candidate = f"{stem} {n}{suffix}"
    return f"{ATTACHMENTS_FOLDER}/{candidate}"


@callback
def async_create_ticket(manager: NotesVault) -> str:
    """Return the path of a link that takes one picture, once."""
    now = manager.hass.loop.time()
    # Links nobody used are dropped here, so they can't pile up.
    for ticket, expires in list(manager.upload_tickets.items()):
        if expires <= now:
            del manager.upload_tickets[ticket]
    ticket = secrets.token_urlsafe(32)
    manager.upload_tickets[ticket] = now + TICKET_LIFETIME.total_seconds()
    return f"{UPLOAD_URL}/{ticket}"


class _RefusedError(Exception):
    """An upload that can't be stored, with the status and reason to answer."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


async def _store_upload(manager: NotesVault, request: web.Request) -> str:
    """Take a multipart `file`, check what it is, and return where it's stored."""
    hass = manager.hass
    try:
        reader = await request.multipart()
    except (AssertionError, ValueError) as err:
        raise _RefusedError(400, "Expected a multipart upload") from err
    field = await reader.next()
    while field is not None and getattr(field, "name", None) != "file":
        field = await reader.next()
    if field is None:
        raise _RefusedError(400, "No file in the upload")

    data = bytearray()
    while chunk := await field.read_chunk(64 * 1024):
        data.extend(chunk)
        if len(data) > MAX_UPLOAD:
            raise _RefusedError(413, "That file is too large")
    suffix = _upload_suffix(bytes(data[:16]))
    if suffix is None:
        raise _RefusedError(
            415, "That isn't a JPEG, PNG, GIF or WebP picture, or a PDF"
        )
    # The name comes from the client: keep only what's safe as a file name.
    # Some clients percent-encode it.
    raw = unquote(field.filename or "Picture").replace("\\", "/").rsplit("/", 1)[-1]
    stem = safe_name(raw.rsplit(".", 1)[0] if "." in raw else raw)

    async with manager.lock:
        path = await hass.async_add_executor_job(_free_path, manager, stem, suffix)
        await hass.async_add_executor_job(manager.vault.write_bytes, path, data)
    return path


class NotesVaultUploadView(HomeAssistantView):
    """Save one uploaded picture or PDF in the attachments folder."""

    url = UPLOAD_URL
    name = "api:notes_vault:upload"
    requires_auth = True

    def __init__(self, hass: HomeAssistant) -> None:
        """Look the vault up per request, like the other views."""
        self.hass = hass

    async def post(self, request: web.Request) -> web.Response:
        """Take a multipart `file`, check what it is, and store it.

        Returns the stored file's `name`, which is what an `![[...]]` embed uses,
        its vault `path`, and a `url` to show it with right away.
        """
        manager = loaded_manager(self.hass)
        if manager is None:
            return web.Response(status=404)
        if not request[KEY_HASS_USER].is_admin:
            return web.Response(status=403, text="Adding files needs an administrator")
        try:
            path = await _store_upload(manager, request)
        except _RefusedError as err:
            return web.Response(status=err.status, text=err.reason)
        name = path.rsplit("/", 1)[-1]
        url = async_image_urls(self.hass, manager, {name: path})[name]
        return self.json({"name": name, "path": path, "url": url}, status_code=201)


class NotesVaultTicketView(HomeAssistantView):
    """Save the one file a link from `create_upload` is for."""

    url = UPLOAD_URL + "/{ticket}"
    name = "api:notes_vault:upload_ticket"
    # The ticket in the URL is the authentication.
    requires_auth = False

    def __init__(self, hass: HomeAssistant) -> None:
        """Look the vault up per request, like the other views."""
        self.hass = hass

    async def post(self, request: web.Request, ticket: str) -> web.Response:
        """Store the file and return its vault `path` and the `embed` for a note."""
        manager = loaded_manager(self.hass)
        if manager is None:
            return web.Response(status=404)
        # Taken before anything is read, so a link can't be used twice at once.
        expires = manager.upload_tickets.pop(ticket, None)
        if expires is None or expires <= self.hass.loop.time():
            return web.Response(
                status=403, text="This upload link was used, has expired or never was"
            )
        try:
            path = await _store_upload(manager, request)
        except _RefusedError as err:
            return web.Response(status=err.status, text=err.reason)
        name = path.rsplit("/", 1)[-1]
        return self.json(
            {"name": name, "path": path, "embed": f"![[{name}]]"}, status_code=201
        )

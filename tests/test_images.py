"""Pictures embedded in notes: resolved like Obsidian does, served by signed URL."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
import pytest
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import Unauthorized

from custom_components.notes_vault.manager import NotesVault

PNG = b"\x89PNG\r\n\x1a\nfake"
PDF = b"%PDF-1.7\nfake"
LAMP = "Home Assistant/Entities/light.kitchen_ceiling.md"


def _put(vault_dir: Path, path: str, data: bytes = PNG) -> None:
    full = vault_dir / path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(data)


async def test_images_resolve_like_obsidian(
    manager: NotesVault, vault_dir: Path
) -> None:
    """By vault path, from the note's folder, or by name, nearest copy first."""
    _put(vault_dir, "Attachments/valve box.jpg")
    _put(vault_dir, "Garden/Attachments/My photo.png")
    _put(vault_dir, "Garden/sprinkler.webp")
    _put(vault_dir, "Garden/dup.png")
    _put(vault_dir, "Elsewhere/dup.png")
    _put(vault_dir, "Garden/notes.txt", b"not a picture")
    text = (
        "![[valve box.jpg|300]]\n"
        "![[sprinkler.webp]]\n"
        "![[dup.png]]\n"
        "![[Attachments/valve box.jpg]]\n"
        "![zone map](Attachments/My%20photo.png)\n"
        "![](https://example.com/web.png)\n"
        "![[missing.png]]\n"
        "![[Nowhere/valve box.jpg]]\n"
        "![[notes.txt]]\n"
        "![[../secrets.png]]\n"
    )
    images = await manager.async_resolve_images(text, "Garden/Irrigation.md")
    assert images == {
        "valve box.jpg": "Attachments/valve box.jpg",
        "sprinkler.webp": "Garden/sprinkler.webp",
        "dup.png": "Garden/dup.png",
        "Attachments/valve box.jpg": "Attachments/valve box.jpg",
        "Attachments/My%20photo.png": "Garden/Attachments/My photo.png",
    }


async def test_note_brings_signed_image_urls(
    hass: HomeAssistant,
    home: dict,
    manager: NotesVault,
    hass_ws_client,
    hass_client_no_auth,
    hass_read_only_access_token: str,
    vault_dir: Path,
) -> None:
    """A user who can read a note can load its pictures, and nothing else."""
    await manager.async_sync()
    _put(vault_dir, "Attachments/bulb.png")
    _put(vault_dir, "Private/receipt.png", b"\x89PNGsecret")
    ws = await hass_ws_client(hass)
    await ws.send_json_auto_id(
        {"type": "notes_vault/set", "path": LAMP, "note": "The bulb:\n\n![[bulb.png]]"}
    )
    saved = (await ws.receive_json())["result"]
    assert set(saved["images"]) == {"bulb.png"}

    # A non-administrator reads the light's note and gets the picture's URL.
    user_ws = await hass_ws_client(hass, hass_read_only_access_token)
    await user_ws.send_json_auto_id(
        {"type": "notes_vault/get", "entity_id": "light.kitchen_ceiling"}
    )
    note = (await user_ws.receive_json())["result"]
    url = note["images"]["bulb.png"]
    assert "authSig=" in url

    client = await hass_client_no_auth()
    resp = await client.get(url)
    assert resp.status == 200
    assert await resp.read() == PNG
    assert resp.headers["Content-Type"] == "image/png"
    assert "sandbox" in resp.headers["Content-Security-Policy"]

    # Signing works per path: the URL can't be bent to another picture...
    split = urlsplit(url)
    other = url.replace(split.path, split.path.replace("bulb.png", "receipt.png"))
    assert (await client.get(other)).status in (401, 403)

    # ...nor can a path signed through Home Assistant's own command, without the key.
    await user_ws.send_json_auto_id(
        {"type": "auth/sign_path", "path": "/api/notes_vault/image/Private/receipt.png"}
    )
    signed = (await user_ws.receive_json())["result"]["path"]
    assert (await client.get(signed)).status == 403

    # And without a signature at all, nothing.
    assert (
        await client.get(split.path + "?" + split.query.split("&authSig")[0])
    ).status == 401


async def test_only_pictures_and_pdfs_are_served(
    hass: HomeAssistant,
    manager: NotesVault,
    hass_ws_client,
    hass_client_no_auth,
    vault_dir: Path,
) -> None:
    """A note embedding anything but a picture or PDF gets no URL for it."""
    _put(vault_dir, "doc.html", b"<html>")
    ws = await hass_ws_client(hass)
    await ws.send_json_auto_id(
        {"type": "notes_vault/set", "path": "Manuals.md", "note": "![[doc.html]]"}
    )
    assert (await ws.receive_json())["result"]["images"] == {}


JPEG = b"\xff\xd8\xff\xe0fake jpeg"


def _form(data: bytes, filename: str) -> aiohttp.FormData:
    form = aiohttp.FormData()
    form.add_field("file", data, filename=filename, content_type="image/jpeg")
    return form


async def test_upload_stores_picture_in_attachments(
    hass: HomeAssistant,
    manager: NotesVault,
    hass_client,
    hass_client_no_auth,
    vault_dir: Path,
) -> None:
    """An administrator's upload lands in Attachments, named safely and uniquely."""
    client = await hass_client()
    resp = await client.post(
        "/api/notes_vault/upload",
        data=_form(JPEG, "Irrigation 2026-11-11 22-31-05.jpg"),
    )
    assert resp.status == 201
    first = await resp.json()
    assert first["path"] == "Attachments/Irrigation 2026-11-11 22-31-05.jpg"
    assert (vault_dir / first["path"]).read_bytes() == JPEG

    # The same name again gets a number, never overwrites.
    resp = await client.post(
        "/api/notes_vault/upload",
        data=_form(JPEG, "Irrigation 2026-11-11 22-31-05.jpg"),
    )
    assert (await resp.json())["name"] == "Irrigation 2026-11-11 22-31-05 2.jpg"

    # A name can't climb out of the folder or break an embed; the bytes set the type.
    resp = await client.post(
        "/api/notes_vault/upload", data=_form(PNG, "../../[[evil]]|x.jpg")
    )
    stored = await resp.json()
    assert stored["path"].startswith("Attachments/")
    assert stored["name"].endswith(".png")
    assert not any(c in stored["name"] for c in "[]|/")

    # The returned URL shows the picture right away.
    shown = await (await hass_client_no_auth()).get(first["url"])
    assert shown.status == 200


async def test_upload_refuses_what_isnt_a_picture(
    hass: HomeAssistant,
    manager: NotesVault,
    hass_client,
    hass_read_only_access_token: str,
    vault_dir: Path,
) -> None:
    """Only pictures, and only from administrators."""
    client = await hass_client()
    resp = await client.post(
        "/api/notes_vault/upload", data=_form(b"<svg onload=alert(1)>", "x.jpg")
    )
    assert resp.status == 415

    user = await hass_client(hass_read_only_access_token)
    resp = await user.post("/api/notes_vault/upload", data=_form(JPEG, "x.jpg"))
    assert resp.status == 403
    assert not (vault_dir / "Attachments").exists()


async def _new_link(hass: HomeAssistant) -> str:
    """Ask for an upload link and return its path."""
    hass.config.external_url = "https://ha.example.org"
    result = await hass.services.async_call(
        "notes_vault", "create_upload", {}, blocking=True, return_response=True
    )
    assert result["url"].startswith("https://ha.example.org/api/notes_vault/upload/")
    return urlsplit(result["url"]).path


def _form(data: bytes = PNG, filename: str = "valve box.png") -> aiohttp.FormData:
    form = aiohttp.FormData()
    form.add_field("file", data, filename=filename)
    return form


async def test_upload_link_takes_one_picture_without_login(
    hass: HomeAssistant, manager: NotesVault, vault_dir: Path, hass_client_no_auth
) -> None:
    """The link alone is enough, once: the second picture is refused."""
    client = await hass_client_no_auth()
    link = await _new_link(hass)

    resp = await client.post(link, data=_form())
    assert resp.status == 201
    assert await resp.json() == {
        "name": "valve box.png",
        "path": "Attachments/valve box.png",
        "embed": "![[valve box.png]]",
    }
    assert (vault_dir / "Attachments/valve box.png").read_bytes() == PNG

    assert (await client.post(link, data=_form())).status == 403
    assert len(list((vault_dir / "Attachments").iterdir())) == 1


async def test_upload_link_refuses_the_rest(
    hass: HomeAssistant, manager: NotesVault, vault_dir: Path, hass_client_no_auth
) -> None:
    """Made-up and expired links, and files that aren't pictures, store nothing."""
    client = await hass_client_no_auth()
    made_up = "/api/notes_vault/upload/made-up"
    assert (await client.post(made_up, data=_form())).status == 403

    expired = await _new_link(hass)
    for ticket in manager.upload_tickets:
        manager.upload_tickets[ticket] = hass.loop.time() - 1
    assert (await client.post(expired, data=_form())).status == 403

    link = await _new_link(hass)
    resp = await client.post(link, data=_form(b"<script>", "evil.png"))
    assert resp.status == 415
    assert not (vault_dir / "Attachments").exists()

    # A link doesn't open the login-only upload next to it.
    assert (await client.post("/api/notes_vault/upload", data=_form())).status == 401


async def test_upload_link_needs_an_administrator(
    hass: HomeAssistant, manager: NotesVault, hass_read_only_user
) -> None:
    """Someone who can't write files can't get a link that does."""
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            "notes_vault",
            "create_upload",
            {},
            blocking=True,
            return_response=True,
            context=Context(user_id=hass_read_only_user.id),
        )
    assert not manager.upload_tickets


async def test_pdfs_are_found_and_open_outside_the_sandbox(
    hass: HomeAssistant,
    manager: NotesVault,
    vault_dir: Path,
    hass_ws_client,
    hass_client_no_auth,
) -> None:
    """Embedded and linked PDFs get a URL, and are only ever sent as PDFs."""
    _put(vault_dir, "Attachments/Heat pump manual.pdf", PDF)
    _put(vault_dir, "Attachments/plan.PDF", PDF)
    _put(vault_dir, "Attachments/photo.png")
    (vault_dir / "Forest.md").write_text(
        "![[Heat pump manual.pdf#page=3]]\n[[plan.PDF|the plan]]\n"
        "[[photo.png]] [[Missing.pdf]]\n"
    )
    ws = await hass_ws_client(hass)
    await ws.send_json_auto_id({"type": "notes_vault/get", "path": "Forest.md"})
    images = (await ws.receive_json())["result"]["images"]
    assert set(images) == {"Heat pump manual.pdf", "plan.PDF"}

    client = await hass_client_no_auth()
    for url in images.values():
        resp = await client.get(url)
        assert resp.status == 200
        assert resp.headers["Content-Type"] == "application/pdf"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        # Browsers won't show a PDF in a sandbox.
        assert "Content-Security-Policy" not in resp.headers
        assert await resp.read() == PDF


async def test_upload_link_takes_a_pdf(
    hass: HomeAssistant, manager: NotesVault, vault_dir: Path, hass_client_no_auth
) -> None:
    """A PDF is stored under its own name, and something renamed .pdf isn't."""
    client = await hass_client_no_auth()
    resp = await client.post(await _new_link(hass), data=_form(PDF, "Stand Map.pdf"))
    assert resp.status == 201
    assert (await resp.json())["embed"] == "![[Stand Map.pdf]]"
    assert (vault_dir / "Attachments/Stand Map.pdf").read_bytes() == PDF

    fake = _form(b"<html><script>", "Stand Map.pdf")
    assert (await client.post(await _new_link(hass), data=fake)).status == 415

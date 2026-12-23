"""Scoped mail, calendar, contact and storage operations."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import posixpath
import re
import secrets
import time

TOOLS = {}


def operation(grant, *, read=False):
    def annotate(method):
        TOOLS[method.__name__] = (grant, read)
        return method

    return annotate


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def ident(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9_=-]{1,512}", value):
        raise ValueError()
    return value


def stamp(value):
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", value):
        raise ValueError()
    return int(
        dt.datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
    )


class Native:
    def __init__(self, reader):
        self.reader = reader
        self.previews = {}

    @property
    def client(self):
        return self.reader.client

    @property
    def policy(self):
        return self.reader.policy

    def cleanup(self, folder, confirmation):
        if folder not in self.policy["folders"]:
            raise PermissionError()
        label = {"Trash": "3", "Spam": "4"}[folder]
        previous = self.previews.pop(folder, None)

        def scan():
            rows = self.client.cleanup_rows(label)
            eligible = sorted(ident(row.id) for row in rows if self.reader.allowed(row, folder))
            return eligible, len(rows)

        ids, total = scan()
        if confirmation == "":
            token = secrets.token_hex(32) if ids else ""
            if ids:
                self.previews[folder] = (time.monotonic() + 600, token, digest(ids))
            return {"folder": folder, "eligible": len(ids), "preview": token}
        if (
            not previous
            or not ids
            or time.monotonic() >= previous[0]
            or not hmac.compare_digest(previous[1], confirmation)
            or previous[2] != digest(ids)
        ):
            raise PermissionError()
        removed = 0
        while ids:
            batch = ids[:100]
            self.client.delete_reviewed(label, batch)
            removed += len(batch)
            current, total = scan()
            if current != ids[len(batch) :]:
                raise ValueError()
            ids = current
        return {"folder": folder, "removed": removed, "remaining": total}

    @operation("empty_trash")
    def empty_trash(self, confirmation: str = "") -> dict[str, object]:
        """Preview eligible Trash messages. Report count and get explicit owner approval before submitting preview once. Inspect after failure."""
        return self.cleanup("Trash", confirmation)

    @operation("empty_spam")
    def empty_spam(self, confirmation: str = "") -> dict[str, object]:
        """Preview eligible Spam messages. Report count and get explicit owner approval before submitting preview once. Inspect after failure."""
        return self.cleanup("Spam", confirmation)

    @operation("rsvp")
    def rsvp_event(
        self, event_id: str, snapshot: str, attendee: str, response: str
    ) -> dict[str, object]:
        """After approval set accepted, tentative or declined on the reviewed invitation master. Scheduling may notify the organizer."""
        if attendee not in self.policy["senders"] or not snapshot:
            raise PermissionError()
        status = self.client.rsvp_event(
            *self.reader.event_ref(event_id),
            attendee,
            response,
            snapshot,
        )
        return {"attendee": attendee, "response": status, "verified": True}

    @operation("rsvp", read=True)
    def check_availability(self, start: str, end: str, attendee: str = "") -> dict[str, object]:
        """Get the approved account address's busy schedule in UTC. Failure means unknown, never available."""
        from .scope import address as validate_address

        address = validate_address(attendee or self.policy["senders"][0])
        if address not in self.policy["senders"]:
            raise PermissionError()
        lo, hi = stamp(start), stamp(end)
        if not 0 < hi - lo <= 31 * 86400:
            raise ValueError()
        self.reader.calendar_id()
        slots = self.client.busy_slots(address, lo, hi)

        def utc(ts):
            return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        lines = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//ProtonLite//EN",
            "BEGIN:VFREEBUSY",
            "UID:" + secrets.token_hex(16),
            "DTSTAMP:" + utc(time.time()),
            "DTSTART:" + start,
            "DTEND:" + end,
        ]
        lines.extend("FREEBUSY:" + utc(a) + "/" + utc(b) for a, b in slots)
        return {
            "address": address,
            "available": not slots,
            "freebusy": "\r\n".join([*lines, "END:VFREEBUSY", "END:VCALENDAR", ""]),
        }

    def labels(self):
        rows = {}
        for item in self.client.list_labels():
            if item.get("ParentID") or item["Type"] not in (1, 3):
                continue
            key = ("Folders/" if item["Type"] == 3 else "Labels/") + component(item["Name"])
            if key in rows:
                raise ValueError()
            rows[key] = ident(item["ID"])
        return rows

    @operation("folders")
    def save_folder(self, name: str, previous_name: str = "") -> dict[str, object]:
        """Create or rename a top-level Folders/name or Labels/name entry without overwriting."""
        kind, leaf = name.split("/", 1)
        if kind not in ("Folders", "Labels"):
            raise ValueError()
        component(leaf)
        rows = self.labels()
        if any(key.casefold() == name.casefold() for key in rows):
            raise ValueError()
        if previous_name:
            if not previous_name.startswith(kind + "/"):
                raise ValueError()
            self.client.update_label(rows[previous_name], name=leaf)
        else:
            self.client.create_label(leaf, folder=kind == "Folders")
        if name not in self.labels():
            raise ValueError()
        return {"folder": name}

    @operation("contact_edit")
    def merge_contacts(
        self, target: str, source: str, target_etag: str, source_etag: str
    ) -> dict[str, object]:
        """Merge distinct email, telephone, address and URL fields from two reviewed contacts. Keep the source."""
        resolve = self.reader.resolve
        changed = self.client.merge_contacts(
            resolve("contacts", target),
            resolve("contacts", source),
            target_etag,
            source_etag,
        )
        return {"updated": changed, "source_preserved": True}

    def group(self, row):
        return {
            "path": self.reader.handle("group", row["id"]),
            "name": row["name"],
            "members": sorted(row["members"].values()),
            "etag": row["snapshot"],
        }

    @operation("groups", read=True)
    def list_contact_groups(self, offset: int = 0, limit: int = 50) -> dict[str, object]:
        """List Proton groups and their email members."""
        if not 0 <= offset <= 100000 or not 1 <= limit <= 50:
            raise ValueError()
        rows = list(self.client.contact_groups()[0].values())
        return {
            "groups": [self.group(row) for row in rows[offset : offset + limit]],
            "more": len(rows) > offset + limit,
        }

    @operation("groups")
    def save_contact_group(
        self, name: str, members: list[str], path: str = "", etag: str = ""
    ) -> dict[str, object]:
        """Create a group or replace its membership with unique indexed contact emails. Use path and etag for edits."""
        from .scope import address as validate_address

        if len(component(name)) > 60 or not isinstance(members, list) or len(members) > 500:
            raise ValueError()
        group = self.reader.resolve("group", path) if path else ""
        return self.group(
            self.client.save_contact_group(
                group, name, [validate_address(e) for e in members], etag
            )
        )

    @operation("contact_details", read=True)
    def check_contact_account(self, address: str) -> dict[str, object]:
        """Check an active address on the connected account without changing send permissions."""
        from .scope import address as validate_address

        expected = validate_address(address).casefold()
        rows = self.client.api.get("/core/v4/addresses")["Addresses"]
        return {
            "matches": any(
                row.get("Status") == 1 and row["Email"].casefold() == expected for row in rows
            )
        }

    @operation("contact_details", read=True)
    def read_contact(self, path: str) -> dict[str, object]:
        """Read a contact as a complete vCard and snapshot using its contact_id as path."""
        data, tag = self.client.read_vcard(self.reader.resolve("contacts", path))
        return {"path": path, "content": data, "etag": tag}

    @operation("contact_edit")
    def create_contacts(self, vcards: list[str]) -> dict[str, object]:
        """Create 1–100 new vCards without overwriting. Verify inventory before retrying any failure."""
        if not {"contact_details", "contact_create"} <= set(self.policy["grants"]):
            raise PermissionError()
        ids = self.client.create_vcards(vcards)
        return {"paths": [self.reader.handle("contacts", key) for key in ids]}

    @operation("contact_edit")
    def save_contact(self, vcard: str, path: str = "", etag: str = "") -> dict[str, object]:
        """Create a complete vCard or replace one reviewed record with matching UID and etag."""
        if not path and "contact_create" not in self.policy["grants"]:
            raise PermissionError()
        key = self.reader.resolve("contacts", path) if path else ""
        result = self.client.save_vcard(vcard, key, etag)
        return {"path": self.reader.handle("contacts", result)}

    @operation("event_edit", read=True)
    def read_event(self, path: str) -> dict[str, object]:
        """Read the selected calendar record as iCalendar, with recurrence, attendees and snapshot."""
        data, tag = self.client.read_ical(*self.reader.event_ref(path))
        return {"path": path, "content": data, "etag": tag}

    @operation("event_edit")
    def save_event(
        self, icalendar: str, path: str = "", etag: str = "", calendar: str = "default"
    ) -> dict[str, object]:
        """Create or edit a reviewed iCalendar event. Use RSVP to change attendee responses. No invitation mail."""
        if not path and "event_create" not in self.policy["grants"]:
            raise PermissionError()
        selected = self.reader.calendar_id(calendar)
        key = self.reader.resolve(("calendar", calendar, selected), path) if path else ""
        result = self.client.save_ical(selected, icalendar, key, etag)
        return {"path": self.reader.handle(("calendar", calendar, selected), result)}

    def destination(self, path):
        parent, name = self.reader.split_path(path)
        root = self.reader.drive_folder(parent)
        if any(r["name"].casefold() == name.casefold() for r in self.reader.drive_entries(parent)):
            raise ValueError()
        return root, name

    def item(self, path, etag, directory=False):
        parent, name = self.reader.split_path(path)
        rows = [r for r in self.reader.drive_entries(parent) if r["name"] == name]
        if len(rows) != 1 or (rows[0]["type"] == "folder") != directory or not etag:
            raise ValueError()
        row = rows[0]
        if self.reader.file_handle(row, parent).get("file_id") != etag:
            raise ValueError()
        guard = {
            "expected_link": ident(row["link_id"]),
            "expected_revision": "DIRECTORY" if directory else ident(row["revision_id"]),
        }
        return posixpath.join(self.reader.drive_folder(parent), name), guard

    def replace_file(self, path, etag, data, mime):
        # Preserve the original before replacement. Never erase it on a failed or ambiguous upload.
        self.item(path, etag)
        self.ensure("ProtonLite Versions")
        previous = f"ProtonLite Versions/{digest(path)}-{int(time.time())}-{secrets.token_hex(8)}"
        self.transfer(path, previous, etag)
        parent, name = self.destination(path)
        self.client.drive().upload(parent, name, data, mime)
        return {"path": path, "previous": previous, "new_link": True}

    def transfer(self, path, destination, etag, directory=False):
        if destination == path or destination.startswith(path + "/"):
            raise ValueError()
        parent, name = self.destination(destination)
        src, guard = self.item(path, etag, directory)
        drive = self.client.drive()
        if parent == posixpath.dirname(src):
            drive.rename(src, name, **guard)
        else:
            drive.move(src, parent, new_name=name, **guard)
        return {"path": destination}

    @operation("tree_write")
    def create_directory(self, path: str) -> dict[str, object]:
        """Create a new directory under the selected root."""
        parent, name = self.destination(path)
        self.client.drive().create_folder(parent, name)
        return {"path": path}

    @operation("tree_write")
    def move_file(self, path: str, destination: str, etag: str) -> dict[str, object]:
        """Move a reviewed file without overwriting. Use file_id as etag."""
        return self.transfer(path, destination, etag)

    @operation("tree_write")
    def move_directory(self, path: str, destination: str, etag: str) -> dict[str, object]:
        """Move or rename the entire reviewed folder, including its children."""
        return self.transfer(path, destination, etag, True)

    @operation("tree_write")
    def copy_directory(self, path: str, destination: str, etag: str) -> dict[str, object]:
        """Copy a directory to a new path. Inspect partial copies after errors. Limit 100 entries and 5 MiB each."""
        if destination == path or destination.startswith(path + "/"):
            raise ValueError()
        self.destination(destination)
        self.item(path, etag, True)
        queue = [(path, destination, etag, True)]
        for src, dst, tag, folder in queue:
            if not folder:
                continue
            for row in self.reader.drive_entries(src):
                if len(queue) > 100:
                    raise ValueError()
                name = component(row["name"])
                queue.append(
                    (
                        src + "/" + name,
                        dst + "/" + name,
                        self.reader.file_handle(row, src)["file_id"],
                        row["type"] == "folder",
                    )
                )
        for src, dst, tag, folder in queue:
            full, guard = self.item(src, tag, folder)
            parent, leaf = self.destination(dst)
            drive = self.client.drive()
            if folder:
                drive.create_folder(parent, leaf)
            else:
                _, mime, data = drive.download(
                    full,
                    size_limit=5242880,
                    expected_revision=guard["expected_revision"],
                )
                drive.upload(parent, leaf, data, mime)
        return {"path": destination, "entries": len(queue)}

    @operation("tree_write")
    def delete_directory(self, path: str, etag: str, confirm_path: str) -> dict[str, object]:
        """Permanently delete an entire directory, including new children. Get owner approval then repeat the exact path."""
        if not path or path != confirm_path:
            raise PermissionError()
        full, guard = self.item(path, etag, True)
        self.client.drive().delete_child(full, **guard)
        return {"deleted_tree": path}

    @operation("tree_write")
    def delete_resource(self, service: str, path: str, etag: str) -> dict[str, object]:
        """Delete one explicitly approved, reviewed contact, event or Drive file. May be permanent."""
        if service == "drive":
            full, guard = self.item(path, etag)
            self.client.drive().delete_child(full, **guard)
        elif service == "contacts":
            return self.reader.native("delete_contact", dict(contact_id=path, snapshot=etag))
        elif service == "calendar":
            return self.reader.native("delete_event", dict(event_id=path, snapshot=etag))
        else:
            raise ValueError()
        return {"deleted": path}

    def ensure(self, name):
        rows = [r for r in self.reader.drive_entries() if r["name"].casefold() == name.casefold()]
        if not rows:
            self.client.drive().create_folder(self.reader.drive_folder(""), name)
        elif len(rows) != 1 or rows[0]["name"] != name or rows[0]["type"] != "folder":
            raise ValueError()

    def special(self, folder, prefix, offset, limit):
        if type(offset) is not int or not 0 <= offset <= 100000 or not 1 <= limit <= 50:
            raise ValueError()
        if not any(
            r["name"] == folder and r["type"] == "folder" for r in self.reader.drive_entries()
        ):
            return {"items": [], "more": False}
        rows = [r for r in self.reader.drive_entries(folder) if r["name"].startswith(prefix)]
        return {
            "items": [
                {
                    "path": folder + "/" + component(row["name"]),
                    "collection": row["type"] == "folder",
                    "etag": self.reader.file_handle(row, folder)["file_id"],
                }
                for row in rows[offset : offset + limit]
            ],
            "more": offset + limit < len(rows),
        }

    @operation("tree_write", read=True)
    def list_drive_trash(self, offset: int = 0, limit: int = 50) -> dict[str, object]:
        """List the ProtonLite recovery folder, separate from Proton's account-wide Trash."""
        return self.special("ProtonLite Recovery", "", offset, limit)

    @operation("tree_write")
    def trash_drive_item(self, path: str, etag: str, directory: bool = False) -> dict[str, object]:
        """Move to the recovery folder. Remember the original path for restore."""
        if path.split("/")[0] in ("ProtonLite Recovery", "ProtonLite Versions"):
            raise ValueError()
        self.item(path, etag, directory)
        self.ensure("ProtonLite Recovery")
        return self.transfer(
            path,
            "ProtonLite Recovery/" + secrets.token_hex(12) + "-" + path.split("/")[-1],
            etag,
            directory,
        )

    @operation("tree_write")
    def restore_drive_item(
        self, path: str, destination: str, etag: str, directory: bool = False
    ) -> dict[str, object]:
        """Move a reviewed recovery item to an unused path."""
        if not path.startswith("ProtonLite Recovery/") or destination.startswith(
            "ProtonLite Recovery/"
        ):
            raise ValueError()
        return self.transfer(path, destination, etag, directory)

    @operation("tree_write", read=True)
    def list_file_versions(self, path: str, offset: int = 0, limit: int = 50) -> dict[str, object]:
        """List ProtonLite copies by original relative path."""
        self.reader.split_path(path)
        return self.special("ProtonLite Versions", digest(path) + "-", offset, limit)

    def copy_reviewed(self, src, dest, etag):
        parent, name = self.destination(dest)
        full, guard = self.item(src, etag)
        drive = self.client.drive()
        _, mime, data = drive.download(
            full, size_limit=5242880, expected_revision=guard["expected_revision"]
        )
        drive.upload(parent, name, data, mime)
        return {"path": dest}

    @operation("tree_write")
    def snapshot_file(self, path: str, etag: str) -> dict[str, object]:
        """Keep a reviewed file in the ProtonLite Versions directory."""
        self.item(path, etag)
        self.ensure("ProtonLite Versions")
        dest = f"ProtonLite Versions/{digest(path)}-{int(time.time())}-{secrets.token_hex(8)}"
        return self.copy_reviewed(path, dest, etag)

    @operation("tree_write")
    def restore_file_version(self, snapshot: str, destination: str, etag: str) -> dict[str, object]:
        """Recover a reviewed snapshot as a new file, preserving the snapshot."""
        if not snapshot.startswith("ProtonLite Versions/") or destination.startswith(
            "ProtonLite Versions/"
        ):
            raise ValueError()
        return self.copy_reviewed(snapshot, destination, etag)

    @operation("shares", read=True)
    def list_share_destinations(self) -> dict[str, object]:
        """List approved shared-folder aliases without private paths."""
        return {"destinations": sorted(self.policy.get("shares", {}))}

    def shared_rows(self, alias):
        root = self.policy["shares"][alias]
        return root, self.client.drive().list_folder(root)

    @operation("shares", read=True)
    def list_shared_files(self, alias: str, offset: int = 0, limit: int = 50) -> dict[str, object]:
        """Review files in one approved shared folder."""
        if not 1 <= limit <= 50 or not 0 <= offset <= 100000:
            raise ValueError()
        _, rows = self.shared_rows(alias)
        files = [r for r in rows if r["type"] == "file"]
        return {
            "items": [
                {
                    "name": component(r["name"]),
                    "etag": self.reader.handle(
                        ("share", alias, r["name"], r["revision_id"]), r["link_id"]
                    ),
                }
                for r in files[offset : offset + limit]
            ],
            "more": offset + limit < len(files),
        }

    @operation("shares")
    def share_file(self, path: str, alias: str, filename: str, etag: str) -> dict[str, object]:
        """Publish a reviewed copy to an owner-approved shared folder only after confirming audience and file."""
        component(filename)
        root, rows = self.shared_rows(alias)
        if any(r["name"].casefold() == filename.casefold() for r in rows):
            raise ValueError()
        src, guard = self.item(path, etag)
        drive = self.client.drive()
        _, mime, data = drive.download(
            src, size_limit=5242880, expected_revision=guard["expected_revision"]
        )
        drive.upload(root, filename, data, mime)
        return {"published": filename, "alias": alias}

    @operation("shares")
    def unshare_file(self, alias: str, filename: str, etag: str) -> dict[str, object]:
        """Remove a reviewed copy from a dedicated share. Cannot recall downloads."""
        component(filename)
        root, rows = self.shared_rows(alias)
        (row,) = [r for r in rows if r["name"] == filename and r["type"] == "file"]
        link = self.reader.resolve(("share", alias, filename, row["revision_id"]), etag)
        if row["link_id"] != link:
            raise ValueError()
        self.client.drive().trash(
            root + "/" + filename,
            expected_link=link,
            expected_revision=ident(row["revision_id"]),
        )
        return {"removed": filename}


def component(value):
    if (
        not isinstance(value, str)
        or not value
        or value in (".", "..")
        or value.strip() != value
        or len(value) > 255
        or re.search(r"[/\\\x00-\x1f\x7f]", value)
    ):
        raise ValueError()
    return value

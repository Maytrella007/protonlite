"""Stateful scoped provider for a single authenticated account."""

import base64
from collections import OrderedDict
import datetime as dt
import hashlib
import os
import posixpath
import re
import secrets
from pathlib import Path

from . import management, scope as rules


def text(value, limit=400):
    if not isinstance(value, str):
        raise TypeError()
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", value)[:limit]


def window(value):
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", value):
        raise ValueError()
    when = dt.datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    return int(when.timestamp())


def safe_root(path):
    if (
        not isinstance(path, str)
        or len(path) > 512
        or text(path, 512) != path
        or any(p in {"", ".", ".."} for p in path.split("/"))
        or "\\" in path
    ):
        raise ValueError()
    return path


def page(rows, offset, limit):
    items = []
    for i, row in enumerate(rows):
        if i >= offset + limit:
            return {"items": items, "more": True}
        if i >= offset:
            items.append(row)
    return {"items": items, "more": False}


MAX_BYTES = 5 * 1024 * 1024


def field(value, size=400):
    if not value or text(value, size) != value:
        raise ValueError()
    return value


def filename(value):
    if "/" in safe_root(value) or value.strip() != value:
        raise ValueError()
    return value


def event_times(args):
    from zoneinfo import ZoneInfo

    if not args.get("timezone"):
        return times(args)
    zone = ZoneInfo(args["timezone"])

    def local(value):
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}", value):
            raise ValueError()
        result = dt.datetime.strptime(value, "%Y%m%dT%H%M%S").replace(tzinfo=zone)
        if result.astimezone(dt.timezone.utc).astimezone(zone) != result:
            raise ValueError()
        return result

    start, end = local(args["start"]), local(args["end"])
    if not 0 < end.timestamp() - start.timestamp() <= 31 * 86400:
        raise ValueError()
    return start, end


def times(args):
    start, end = [
        dt.datetime.fromtimestamp(window(args[k]), dt.timezone.utc) for k in ("start", "end")
    ]
    if not dt.timedelta() < end - start <= dt.timedelta(days=31):
        raise ValueError()
    return start, end


class ProtonProvider:
    """Dispatch scoped operations for one account. Serialize calls per instance."""

    backend = "protonlite"
    supported = frozenset({"mail", "calendar", "contacts", "drive", "probe", *rules.TOOLS})

    @classmethod
    def from_session(cls, path, policy):
        """Open the selected account with a private copy of the trusted policy."""
        from copy import deepcopy

        policy = deepcopy(policy)
        client = open_client(path, policy.get("grants", []))
        check_account(client, policy)
        return cls(client, policy)

    def __init__(self, client, policy):
        self.client = client
        self.policy = policy
        self.handles = OrderedDict()
        self.lookup = {}
        self.operations = management.Native(self)

    def handle(self, scope, ident):
        if not re.fullmatch("[A-Za-z0-9_=-]{1,512}", ident):
            raise ValueError()
        pair = (scope, ident)
        if pair in self.handles:
            self.handles.move_to_end(pair)
            return self.handles[pair]
        token = secrets.token_urlsafe(24)
        self.handles[pair] = token
        self.lookup[token] = pair
        # A complete contact index must stay addressable through paginated verification.
        if len(self.handles) > 16384:
            del self.lookup[self.handles.popitem(last=False)[1]]
        return token

    def resolve(self, scope, token):
        actual, ident = self.lookup[token]
        if scope != actual:
            raise PermissionError()
        return ident

    def labels(self):
        labels = {key: rules.LABELS[key] for key in self.policy.get("folders", ["INBOX"])}
        if "folders" in self.policy.get("grants", []):
            labels.update(self.operations.labels())
        return labels

    def label(self, folder):
        if folder in self.policy.get("folders", ["INBOX"]):
            return rules.LABELS[folder]
        return self.labels()[folder]

    def allowed(self, row, folder, label=None):
        sender = row.sender.address.casefold()
        blocked = {value.casefold() for value in self.policy["blocked_senders"]}
        return (
            (label or self.label(folder)) in row.labels
            and re.fullmatch(r"[^\s@<>,;]+@[^\s@<>,;]+", sender)
            and sender not in blocked
            and "@" + sender.rsplit("@", 1)[1] not in blocked
        )

    def message(self, folder, token, decrypt=False):
        ident = self.resolve(folder, token)
        row = self.client.read_message(ident, decrypt=decrypt)
        if row.id != ident or not self.allowed(row, folder):
            raise PermissionError()
        return row

    def attachment(self, args):
        folder = args["folder"]
        row = self.message(folder, args["message_id"])
        number = args["number"]
        if type(number) is not int or not 1 <= number <= len(row.attachments):
            raise ValueError()
        ident = row.attachments[number - 1]["ID"]
        if not re.fullmatch("[A-Za-z0-9_=-]{1,512}", ident):
            raise ValueError()
        return self.client.get_attachment(
            row.id,
            attachment_id=ident,
            required_label=self.label(folder),
            size_limit=MAX_BYTES,
        )

    def organize(self, name, args):
        folder = args["folder"]
        ids = [self.message(folder, args["message_id"]).id]
        moves = {
            "delete_email": "Trash",
            "move_to_spam": "Spam",
            "archive_email": "Archive",
        }
        action = "move" if name in moves else args["action"]
        if action in ("move", "copy"):
            dest = moves.get(name, args.get("destination"))
            if (
                dest == folder
                or not isinstance(dest, str)
                or (action == "copy" and not dest.startswith("Labels/"))
                or (action == "move" and dest.startswith("Labels/"))
                or dest in ("Drafts", "Sent")
            ):
                raise ValueError()
            count = self.client.apply_label(self.label(dest), ids)
        elif action in ("flag", "unflag"):
            apply = self.client.apply_label if action == "flag" else self.client.remove_label
            count = apply("10", ids)
        elif action in ("read", "unread"):
            mark = self.client.mark_read if action == "read" else self.client.mark_unread
            count = mark(ids)
        else:
            raise ValueError()
        if count != 1:
            raise ValueError()
        return {"accepted": True}

    def drive_folder(self, folder):
        configured = self.policy["drive_root"]
        root = "" if configured == "/" else safe_root(configured)
        if folder == "":
            return root
        if "tree" not in self.policy.get("grants", []):
            raise PermissionError()
        return safe_root(posixpath.join(root, safe_root(folder)))

    def split_path(self, path):
        folder, _, name = safe_root(path).rpartition("/")
        self.drive_folder(folder)
        return folder, filename(name)

    def download(self, path):
        if not rules.enabled(self.policy, "download_file"):
            raise PermissionError()
        folder, name = self.split_path(path)
        matches = [
            r for r in self.drive_entries(folder) if r["name"] == name and r["type"] == "file"
        ]
        if len(matches) != 1 or not matches[0].get("revision_id"):
            raise ValueError()
        revision = matches[0]["revision_id"]
        return self.client.drive().download(
            posixpath.join(self.drive_folder(folder), name),
            size_limit=MAX_BYTES,
            expected_revision=revision,
        )

    def forwarded_message(self, folder, token):
        from email.message import EmailMessage
        from email.policy import SMTP

        if not rules.enabled(self.policy, "read_email"):
            raise PermissionError()
        row = self.message(folder, token, decrypt=True)
        eml = EmailMessage(policy=SMTP)
        eml["From"] = rules.address(row.sender.address)
        eml["Subject"] = field(row.subject or "(no subject)")
        eml["Date"] = dt.datetime.fromtimestamp(row.time, dt.timezone.utc)
        for header, addresses in (("To", row.to), ("Cc", row.cc)):
            if addresses:
                eml[header] = ", ".join(rules.address(r.address) for r in addresses)
        eml.set_content(row.text)
        if row.attachments and (
            len(row.attachments) > 10 or not rules.enabled(self.policy, "download_attachment")
        ):
            raise PermissionError()
        for item in row.attachments:
            name, _, data = self.client.get_attachment(
                row.id,
                attachment_id=management.ident(item["ID"]),
                required_label=self.label(folder),
                size_limit=MAX_BYTES,
            )
            eml.add_attachment(
                data,
                maintype="application",
                subtype="octet-stream",
                filename=filename(name),
            )
            if len(eml.as_bytes()) > MAX_BYTES:
                raise ValueError()
        return eml.as_bytes()

    def compose(self, name, args):
        sender = rules.address(args["sender"])
        recipients = args["recipients"]
        if (
            sender not in self.policy["senders"]
            or not isinstance(recipients, list)
            or not 1 <= len(recipients) <= 25
        ):
            raise ValueError()
        recipients = [rules.address(r) for r in recipients]
        subject = field(args["subject"])
        body = args["body"]
        if not isinstance(body, str) or "\x00" in body or len(body.encode()) > 100000:
            raise ValueError()
        reply = args.get("reply_id")
        forward = args.get("forward_id")
        attached = args.get("forward_as_message", False)
        if type(attached) is not bool or (attached and (not forward or reply)):
            raise ValueError()
        if forward and not attached:
            if reply or not rules.enabled(self.policy, "read_email"):
                raise ValueError()
            source = self.message(args["folder"], forward, decrypt=True)
            if len(source.text) > 12000:
                raise ValueError()
            body += (
                "\n\n---------- Forwarded message ----------\n"
                f"From: {text(source.sender.address)}\nSubject: {text(source.subject)}\n\n{source.text}"
            )
            if len(body.encode()) > 100000 or "\x00" in body:
                raise ValueError()
        parent = self.message(args["folder"], reply).id if reply else ""
        files = args.get("files") or {}
        if not isinstance(files, dict) or len(files) > 10:
            raise ValueError()
        attachments = []
        total = len(body.encode())
        if attached:
            data = self.forwarded_message(args["folder"], forward)
            total += 4 * ((len(data) + 2) // 3)
            attachments.append({"name": "forwarded.eml", "mime": "message/rfc822", "data": data})
        invitation = args.get("invitation")
        if invitation:
            lines = invitation.splitlines()
            if (
                lines[0] != "BEGIN:VCALENDAR"
                or lines[-1] != "END:VCALENDAR"
                or [l for l in lines if l.upper().startswith("METHOD:")] != ["METHOD:REPLY"]
                or len(invitation.encode()) > 100000
            ):
                raise ValueError()
            data = invitation.encode()
            total += 4 * ((len(data) + 2) // 3)
            attachments.append(
                {
                    "name": "reply.ics",
                    "mime": "text/calendar; method=REPLY",
                    "data": data,
                }
            )
        for path, digest in files.items():
            _, _, data = self.download(path)
            total += 4 * ((len(data) + 2) // 3)
            if total > MAX_BYTES or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError()
            attachments.append(
                {
                    "name": filename(path.split("/")[-1]),
                    "mime": "application/octet-stream",
                    "data": data,
                }
            )
        if total > MAX_BYTES:
            raise ValueError()
        draft = name == "save_draft"
        submit = self.client.save_draft if draft else self.client.send
        submit(
            to=recipients,
            from_address=sender,
            subject=subject,
            body=body,
            parent_id=parent,
            attachments=attachments,
        )
        return {"saved" if draft else "sent": True}

    def contact(self, name, args):
        ident = self.resolve("contacts", args["contact_id"])
        row, snapshot = self.client.review_contact(ident)
        if row.id != ident or not snapshot:
            raise ValueError()
        if name == "get_contact":
            return dict(
                {k: getattr(row, k) for k in ("name", "emails", "phones", "org", "title", "note")},
                snapshot=snapshot,
            )
        if args["snapshot"] != snapshot:
            raise ValueError()
        if name == "delete_contact":
            if not self.client.remove_contact(ident, expected_snapshot=snapshot):
                raise ValueError()
            return {"deleted": True}
        changes = {}
        for key in ("name", "org", "title", "note", "emails", "phones"):
            value = args.get(key)
            if value is None:
                continue
            if key in ("emails", "phones"):
                if not isinstance(value, list) or len(value) > 50:
                    raise ValueError()
                changes[key] = [rules.address(v) if key == "emails" else field(v) for v in value]
            else:
                changes[key] = field(value, 4000) if value != "" or key == "name" else ""
        if not changes:
            raise ValueError()
        self.client.update_contact(ident, expected_snapshot=snapshot, **changes)
        return {"updated": True}

    def event(self, name, args):
        calendar, ident = self.event_ref(args["event_id"])
        row, snapshot = self.client.review_event(calendar, ident)
        if row.id != ident or not snapshot:
            raise ValueError()
        recurring = bool(row.rrule or row.recurrence_id is not None or row.exdates)
        if name == "get_event":
            return {
                "title": row.title,
                "location": row.location,
                "description": row.description,
                "start_epoch": row.start,
                "end_epoch": row.end,
                "all_day": row.full_day,
                "recurring": recurring,
                "attendees": row.num_attendees,
                "organizer": getattr(row, "organizer", ""),
                "snapshot": snapshot,
            }
        if args["snapshot"] != snapshot:
            raise ValueError()
        if name == "delete_event":
            if (
                recurring
                or row.num_attendees
                or not self.client.delete_event(calendar, ident, expected_snapshot=snapshot)
            ):
                raise ValueError()
            return {"deleted": True}
        changes = {}
        for key in ("title", "location", "description"):
            if args.get(key) is not None:
                value = args[key]
                changes["summary" if key == "title" else key] = (
                    field(value, 4000) if value != "" or key == "title" else ""
                )
        if args.get("start") is not None or args.get("end") is not None:
            if recurring or row.full_day or row.num_attendees:
                raise ValueError()
            changes["start"], changes["end"] = times(args)
        if not changes:
            raise ValueError()
        self.client.update_event(calendar, ident, expected_snapshot=snapshot, **changes)
        return {"updated": True}

    def file_handle(self, row, folder=""):
        if (
            row["type"] == "folder"
            and row.get("link_id")
            and rules.enabled(self.policy, "move_directory")
        ):
            token = self.handle(("directory", folder, row["name"]), row["link_id"])
            return {"file_id": token, "etag": token}
        if (
            not rules.enabled(self.policy, "rename_file")
            or row["type"] != "file"
            or not row.get("link_id")
            or not row.get("revision_id")
        ):
            return {}
        scope = ("drive", folder, row["name"], row["revision_id"])
        token = self.handle(scope, row["link_id"])
        return {"file_id": token, "etag": token}

    def change_file(self, name, args):
        folder, path = self.split_path(args["path"])
        rows = self.drive_entries(folder)
        matches = [r for r in rows if r["name"] == path]
        if (
            len(matches) != 1
            or not args["file_id"]
            or self.file_handle(matches[0], folder).get("file_id") != args["file_id"]
        ):
            raise ValueError()
        full = posixpath.join(self.drive_folder(folder), path)
        guard = dict(
            expected_link=matches[0]["link_id"],
            expected_revision=matches[0]["revision_id"],
        )
        if name == "trash_file":
            self.client.drive().trash(full, **guard)
            return {"trashed": True}
        target = filename(args["new_name"])
        if any(r["name"].casefold() == target.casefold() for r in rows):
            raise ValueError()
        self.client.drive().rename(full, target, **guard)
        return {"renamed": True}

    def native(self, name, args):
        if not rules.enabled(self.policy, name):
            raise PermissionError()
        if name == "create_contacts" and not callable(getattr(self.client, "create_vcards", None)):
            raise RuntimeError("Missing batch contact support.")
        if name in management.TOOLS:
            return getattr(self.operations, name)(**args)
        if name == "search_files":
            return self.search_files(**args)
        if name == "list_calendars":
            return {
                "calendars": ["default", *self.policy.get("calendars", {})],
                "selected_only": True,
                "connected": bool(self.calendar_id()),
            }
        if name == "search_events":
            query = field(args["query"], 160).casefold()
            result = self.calendar(
                args["start"],
                args["end"],
                50,
                args.get("calendar", "default"),
                args.get("offset", 0),
            )
            result["items"] = [r for r in result["items"] if query in r["title"].casefold()]
            return result
        if name == "list_contact_ids":
            limit, offset = args.get("limit", 50), args.get("offset", 0)
            if (
                type(limit) is not int
                or not 1 <= limit <= 50
                or type(offset) is not int
                or not 0 <= offset <= 100000
            ):
                raise ValueError("Invalid contact page.")
            if not callable(getattr(self.client, "list_contact_ids", None)):
                raise RuntimeError("Missing contact inventory support.")
            return page(
                (
                    {"contact_id": self.handle("contacts", key)}
                    for key in self.client.list_contact_ids()
                ),
                offset,
                limit,
            )
        if name == "find_duplicate_contacts":
            groups = {}
            for row in self.client.list_contact_emails():
                email = row["email"].strip().casefold()
                if email:
                    groups.setdefault(email, set()).add(row["contact_id"])
            duplicates = [(email, ids) for email, ids in groups.items() if len(ids) > 1]
            return {
                "items": [
                    {
                        "email": text(email),
                        "contacts": [self.handle("contacts", ident) for ident in sorted(ids)[:50]],
                        "count": len(ids),
                    }
                    for email, ids in duplicates[:50]
                ],
                "more": len(duplicates) > 50,
            }
        if name == "list_folders":
            rows = self.client.api.get("/mail/v4/messages/count")["Counts"]
            counts = {
                r["LabelID"]: {
                    "MESSAGES": str(int(r["Total"])),
                    "UNSEEN": str(int(r["Unread"])),
                }
                for r in rows
                if "Total" in r and "Unread" in r
            }
            return {
                "folders": [
                    {"folder": folder, "counts": counts.get(label, {})}
                    for folder, label in self.labels().items()
                ]
            }
        if name == "read_attachment":
            title, mime, data = self.attachment(args)
            mime = mime.partition(";")[0].lower().strip()
            if mime not in ("text/plain", "text/calendar", "text/csv") or len(data) > MAX_BYTES:
                raise ValueError()
            body = data.decode("utf-8-sig")
            return {
                "name": text(title),
                "type": mime,
                "body": body[:12000],
                "truncated": len(body) > 12000,
            }
        if name == "read_email":
            row = self.message(args["folder"], args["message_id"], decrypt=True)
            body = row.text
            return {
                "From": text(row.sender.address),
                "Subject": text(row.subject),
                "body": body[:12000],
                "truncated": len(body) > 12000,
                "attachments": [
                    {"number": i, "name": text(a.get("Name", ""))}
                    for i, a in enumerate(row.attachments, 1)
                ],
            }
        if rules.TOOLS[name] == "organize":
            return self.organize(name, args)
        if name in ("save_draft", "send_email"):
            return self.compose(name, args)
        if name in ("get_contact", "update_contact", "delete_contact"):
            return self.contact(name, args)
        if name in ("get_event", "update_event", "delete_event"):
            return self.event(name, args)
        if name in ("rename_file", "trash_file"):
            return self.change_file(name, args)
        if name == "create_contact":
            self.client.create_contact(
                name=field(args["name"]), emails=[rules.address(args["email"])]
            )
            return {"created": True}
        if name == "create_event":
            start, end = event_times(args)
            result = self.client.create_event(
                self.calendar_id(args.get("calendar", "default")),
                summary=field(args["title"]),
                rrule=args.get("rrule", ""),
                start=start,
                end=end,
                location=field(args.get("location") or " ").strip(),
                description=field(args.get("description") or " ", 4000).strip(),
            )
            if not result.get("id"):
                raise ValueError()
            return {"created": True}
        if name in ("download_attachment", "download_file"):
            title, mime, data = (
                self.attachment(args)
                if name == "download_attachment"
                else self.download(args["path"])
            )
            if len(data) > MAX_BYTES:
                raise ValueError()
            return {
                "name": text(title),
                "type": text(mime),
                "base64": base64.b64encode(data).decode(),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        if name == "upload_file":
            encoded = args.get("content_base64")
            raw = args.get("content")
            if (raw is None) == (encoded is None):
                raise ValueError()
            data = base64.b64decode(encoded, validate=True) if encoded is not None else raw.encode()
            if not 0 < len(data) <= MAX_BYTES:
                raise ValueError()
            mime = "text/plain" if raw is not None else "application/octet-stream"
            if args.get("etag"):
                if not rules.enabled(self.policy, "snapshot_file"):
                    raise PermissionError()
                return self.operations.replace_file(args["path"], args["etag"], data, mime)
            root, leaf = self.operations.destination(args["path"])
            self.client.drive().upload(root, leaf, data, mime)
            return {"created": True}
        if name in ("save_attachment", "create_folder", "copy_file"):
            folder, path = self.split_path(args["name" if name == "create_folder" else "path"])
            if any(r["name"].casefold() == path.casefold() for r in self.drive_entries(folder)):
                raise ValueError()
            root = self.drive_folder(folder)
            if name == "create_folder":
                self.client.drive().create_folder(root, path)
            else:
                mime = "application/octet-stream"
                if name == "save_attachment":
                    data = self.attachment(args)[2]
                elif name == "copy_file":
                    _, _, data = self.download(args["source"])
                    if hashlib.sha256(data).hexdigest() != args["sha256"]:
                        raise ValueError()
                if not 0 < len(data) <= MAX_BYTES:
                    raise ValueError()
                self.client.drive().upload(root, path, data, mime)
            return {"created": True}
        raise ValueError()

    def dispatch(self, name, args):
        if not isinstance(args, dict):
            raise TypeError()
        if name in rules.TOOLS:
            return self.native(name, args)
        if name == "probe":
            service = args["service"]
            if service not in self.policy["services"]:
                raise ValueError()
            if service == "calendar":
                for alias in ["default", *self.policy.get("calendars", {})]:
                    self.calendar_id(alias)
            elif service == "contacts":
                self.client.list_contact_emails()
            elif service == "drive":
                self.drive_entries()
                for alias in self.policy.get("shares", {}):
                    self.operations.shared_rows(alias)
            else:
                raise ValueError()
            return {"ok": True}
        operations = {
            "mail": self.mail,
            "calendar": self.calendar,
            "contacts": self.contacts,
            "drive": self.drive,
        }
        if name != "mail" and name not in self.policy["services"]:
            raise ValueError()
        limit, offset, query = (
            args.get("limit"),
            args.get("offset", 0),
            args.get("query", ""),
        )
        if (
            type(limit) is not int
            or not 1 <= limit <= 50
            or type(offset) is not int
            or not 0 <= offset <= 100000
            or not isinstance(query, str)
            or len(query) > 160
        ):
            raise ValueError()
        return operations[name](**args)

    def mail(
        self,
        folder,
        limit,
        unread,
        query="",
        after_id="",
        page=0,
        offset=0,
        full_text=False,
    ):
        label = self.label(folder)
        if type(unread) is not bool:
            raise ValueError()
        content = rules.enabled(self.policy, "read_email")
        if type(full_text) is not bool or (full_text and (not content or not query or unread)):
            raise ValueError()
        if (
            type(page) is not int
            or not 0 <= page <= 1000
            or not 0 <= offset < 100
            or ((page or after_id or offset) and not content)
            or (after_id and (query or page or unread or offset))
        ):
            raise ValueError()
        rows = self.client.list_messages(
            label=folder.lower() if folder in rules.LABELS else label,
            unread_only=unread,
            limit=100,
            page=page,
        )
        result = {
            "recent_only": True,
            "page": page,
            "more_pages": len(rows) == 100 and content and not after_id,
        }
        if content and not query and not page and not unread:
            # Include filtered arrivals in the scan boundary without exposing their IDs.
            scope = ("arrival", folder)
            head = self.handle(scope, rows[0].id) if rows else self.handle(scope, "EMPTY")
            if after_id:
                actual_scope, anchor = self.lookup[after_id]
                if actual_scope not in (scope, folder):
                    raise PermissionError()
                index = next((i for i, row in enumerate(rows) if row.id == anchor), None)
                if index is None:
                    if anchor != "EMPTY" or actual_scope != scope or len(rows) == 100:
                        raise ValueError()
                    index = len(rows)
                rows = rows[:index][::-1]
            result["cursor"] = head
        messages = []
        for position, row in enumerate(rows[offset:], offset):
            if full_text and position >= offset + 10:
                result["next_offset"] = position
                break
            if not self.allowed(row, folder, label) or (unread and not row.unread):
                continue
            sender = row.sender.address.casefold()
            if query.casefold() not in (sender + " " + row.subject).casefold():
                if not full_text:
                    continue
                opened = self.message(folder, self.handle(folder, row.id), decrypt=True)
                if query.casefold() not in opened.text.casefold():
                    continue
            messages.append(
                {
                    "From": text(row.sender.address),
                    "Subject": text(row.subject),
                    "Date": dt.datetime.fromtimestamp(row.time, dt.timezone.utc).isoformat(),
                    "unread": bool(row.unread),
                }
            )
            if set(self.policy.get("grants", [])) & {
                "content",
                "organize",
                "draft",
                "send",
                "attachments",
            }:
                messages[-1]["message_id"] = self.handle(folder, row.id)
            if len(messages) == limit:
                if not after_id and content and position + 1 < len(rows):
                    result["next_offset"] = position + 1
                if after_id and position + 1 < len(rows):
                    result["cursor"] = messages[-1]["message_id"]
                    result["more_new"] = True
                break
        return dict(result, messages=messages)

    def event_ref(self, token):
        scope, ident = self.lookup[token]
        if not isinstance(scope, tuple) or len(scope) != 3 or scope[0] != "calendar":
            raise PermissionError()
        if self.calendar_id(scope[1]) != scope[2]:
            raise PermissionError()
        return scope[2], ident

    def calendar_id(self, alias="default"):
        selected = (
            self.policy["calendar_id"] if alias == "default" else self.policy["calendars"][alias]
        )
        if not re.fullmatch(r"[A-Za-z0-9_=-]{1,512}", selected) or not any(
            row["ID"] == selected for row in self.client.list_calendars()
        ):
            raise ValueError()
        return selected

    def calendar(self, start, end, limit, calendar="default", offset=0):
        lo, hi = window(start), window(end)
        if not 0 < hi - lo <= 31 * 86400:
            raise ValueError()
        if type(offset) is not int or not 0 <= offset <= 10000:
            raise ValueError()
        selected = self.calendar_id(calendar)
        rows = self.client.list_events(selected, start=lo, end=hi, limit=offset + limit + 1)[
            offset:
        ]
        return {
            "items": [
                {
                    "title": text(e.title),
                    "start_epoch": int(e.start),
                    "end_epoch": int(e.end),
                    "all_day": bool(e.full_day),
                    **(
                        {"event_id": self.handle(("calendar", calendar, selected), e.id)}
                        if rules.enabled(self.policy, "get_event")
                        else {}
                    ),
                }
                for e in rows[:limit]
            ],
            "more": len(rows) > limit,
        }

    def contacts(self, limit, offset=0, query=""):
        rows = self.client.list_contact_emails()
        return page(
            (
                {
                    "name": text(r["name"]),
                    "email": text(r["email"]),
                    **(
                        {"contact_id": self.handle("contacts", r["contact_id"])}
                        if rules.enabled(self.policy, "get_contact")
                        else {}
                    ),
                }
                for r in rows
                if query.casefold() in (r["name"] + " " + r["email"]).casefold()
            ),
            offset,
            limit,
        )

    def drive_entries(self, folder=""):
        path = self.drive_folder(folder)
        return self.client.drive().list_folder(path)

    def search_files(self, query, folder="", max_folders=10):
        query = field(query, 160).casefold()
        if type(max_folders) is not int or not 1 <= max_folders <= 50:
            raise ValueError()
        queue, matches = [folder], []
        truncated = False
        for i in range(max_folders):
            if not queue:
                break
            current = queue.pop(0)
            for row in self.drive_entries(current):
                name = filename(row["name"])
                path = safe_root(current + "/" + name if current else name)
                if row["type"] == "folder":
                    if i + len(queue) + 1 < max_folders:
                        queue.append(path)
                    else:
                        truncated = True
                if query in name.casefold():
                    if len(matches) == 100:
                        return {"items": matches, "truncated": True}
                    matches.append(
                        {
                            "path": path,
                            "collection": row["type"] == "folder",
                            **self.file_handle(row, current),
                        }
                    )
        return {"items": matches, "truncated": truncated}

    def drive(self, limit, folder="", offset=0, query=""):
        return page(
            (
                {
                    "name": text(r["name"]),
                    "collection": r["type"] == "folder",
                    "bytes": int(r["size"]),
                    **self.file_handle(r, folder),
                }
                for r in self.drive_entries(folder)
                if query.casefold() in r["name"].casefold()
            ),
            offset,
            limit,
        )


def restrict_transport(http, grants=()):
    # The pinned SDK uses this requests session for both reads and token rotation.
    original = http.request
    http.trust_env = False

    allowed = [("POST", "auth/v4/refresh")]
    ident = "[A-Za-z0-9_=-]{1,512}"
    if "empty_trash" in grants or "empty_spam" in grants:
        allowed.append(("PUT", "mail/v4/messages/delete"))
    if "rsvp" in grants:
        allowed.append(("PUT", f"calendar/v1/{ident}/events/{ident}/attendees/{ident}"))
    if "groups" in grants:
        allowed.append(("PUT", "contacts/v4/contacts/emails/(label|unlabel)"))
    if "tree_write" in grants:
        allowed.extend(
            [
                ("PUT", f"drive/shares/{ident}/links/{ident}/move"),
                ("POST", f"drive/shares/{ident}/folders/{ident}/delete_multiple"),
            ]
        )
    if "folders" in grants or "groups" in grants:
        allowed.extend([("POST", "core/v4/labels"), ("PUT", f"core/v4/labels/{ident}")])
    if "organize" in grants:
        allowed.append(("PUT", "mail/v4/messages/(read|unread|label|unlabel)"))
    if "draft" in grants or "send" in grants:
        allowed.append(("POST", "mail/v4/(messages|attachments)"))
    if "send" in grants:
        allowed.append(("POST", f"mail/v4/messages/{ident}"))
    if "contact_create" in grants:
        allowed.append(("POST", "contacts/v4/contacts"))
    if "contact_edit" in grants:
        allowed.append(("PUT", f"contacts/v4/contacts/{ident}"))
    if "file_edit" in grants:
        allowed.extend(
            [
                ("PUT", f"drive/shares/{ident}/links/{ident}/rename"),
                ("POST", f"drive/shares/{ident}/folders/{ident}/trash_multiple"),
            ]
        )
    if "event_create" in grants or "event_edit" in grants:
        allowed.append(("PUT", f"calendar/v1/{ident}/events/sync"))
    if "upload" in grants:
        allowed.extend(
            [
                ("POST", f"drive/shares/{ident}/(files|folders)"),
                ("POST", "drive/blocks"),
                ("PUT", f"drive/shares/{ident}/files/{ident}/revisions/{ident}"),
            ]
        )

    def scoped_request(method, url, **kwargs):
        base = "https://mail.proton.me/api/"
        if not url.startswith(base) or (
            method != "GET"
            and not any(
                method == verb and re.fullmatch(route, url[len(base) :]) for verb, route in allowed
            )
        ):
            raise PermissionError()
        if url == base + "mail/v4/messages/delete":
            payload = kwargs.get("json") or {}
            required = {"3": "empty_trash", "4": "empty_spam"}.get(payload.get("CurrentLabelID"))
            if method != "PUT" or required not in grants or not payload.get("IDs"):
                raise PermissionError()
        kwargs["allow_redirects"] = False
        response = original(method, url, **kwargs)
        if 300 <= response.status_code < 400:
            raise PermissionError()
        return response

    http.request = scoped_request


def protect(original_path, target):
    """Migrate a legacy session to a verified, encrypted file."""
    from protonlite.api import read_session, write_session

    target = Path(target)
    original_path = Path(original_path)
    if target.suffix != ".gpg" or target.exists() or target.is_symlink():
        raise PermissionError()
    from protonlite import api

    if not hasattr(api, "_gpg"):
        raise RuntimeError("This client does not support encrypted session storage.")
    original = read_session(original_path)
    write_session(original, target)
    try:
        if read_session(target) != original:
            raise PermissionError()
    except Exception:
        target.unlink(missing_ok=True)
        raise
    original_path.unlink()


def check_features(client_type, grants):
    """Reject grants that require SDK features missing from this installation."""
    import inspect
    from protonlite.drive import DriveReader

    required = {
        "contact_details": "review_contact",
        "contact_edit": "merge_contacts",
        "groups": "save_contact_group",
        "event_edit": "save_ical",
        "rsvp": "rsvp_event",
        "empty_trash": "delete_reviewed",
        "empty_spam": "delete_reviewed",
    }
    for grant in grants:
        if grant not in rules.GRANTS:
            raise ValueError("Unknown grant.")
        if grant in required and not callable(getattr(client_type, required[grant], None)):
            raise RuntimeError(f"Missing SDK support for {grant}.")
    if (
        "draft" in grants
        and "attachments" not in inspect.signature(client_type.save_draft).parameters
    ):
        raise RuntimeError("Missing draft attachment support.")
    if (
        "attachments" in grants
        and "required_label" not in inspect.signature(client_type.get_attachment).parameters
    ):
        raise RuntimeError("Missing scoped attachment support.")
    if (
        "event_create" in grants
        and "rrule" not in inspect.signature(client_type.create_event).parameters
    ):
        raise RuntimeError("Missing calendar recurrence support.")
    if set(grants) & {"file_edit", "tree_write", "download", "shares"} and not hasattr(
        DriveReader, "delete_child"
    ):
        raise RuntimeError("Missing Drive revision support.")


def open_client(path, grants=()):
    """Load an owner-only session and narrow HTTP access to the given grants."""
    from protonlite import ProtonMail

    path = Path(path)
    info = path.lstat()
    if (
        not path.is_file()
        or path.is_symlink()
        or info.st_mode & 0o077
        or info.st_uid != os.getuid()
    ):
        raise PermissionError()
    from protonlite import api

    if path.suffix.lower() == ".gpg" and not hasattr(api, "_gpg"):
        raise RuntimeError("This client does not support encrypted session storage.")
    check_features(ProtonMail, grants)
    client = ProtonMail.from_session(session_path=path, timeout=10)
    if not client.api.session.authenticated:
        raise ValueError()
    restrict_transport(client.api._http, grants)
    return client


def account_id(client):
    ident = client.api.get("/core/v4/users")["User"]["ID"]
    if not isinstance(ident, str) or not ident:
        raise ValueError()
    return ident


def check_account(client, policy):
    if "user_id" in policy:
        if account_id(client) != policy["user_id"]:
            raise PermissionError()
    elif client.api.session.uid != policy["account"]:
        raise PermissionError()


def identity(client, calendars=False):
    rows = client.list_calendars() if calendars else []
    return {
        "user_id": account_id(client),
        "senders": [
            a["Email"]
            for a in client.addresses()
            if a.get("Status") == 1 and a.get("Send") == 1 and a.get("Keys")
        ],
        "calendars": [{"id": c["ID"], "name": text(c.get("Name") or c["ID"])} for c in rows],
    }

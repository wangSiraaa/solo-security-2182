"""Course desk (班务台): training-seat scheduling over the forensic desks.

The narrative this module models
--------------------------------
A seized / duplicated case volume ("卷宗") is turned into a *classroom
exercise*.  The source is received by the forensic intake desk exactly as in
the rest of this project; the course desk then hands a **scope-limited practice
copy** ("练习副本") to a class, allocates the class's single **practice seat**
("实践席"), records the **submitted progress** at the academic office, and
issues a self-verifying **course receipt**.

The invariants that make the answers unambiguous:

* **Per-student receipt, not shared draft.**  A student's task may advance
  through a cell only if (a) the cited page still has a *live* license and
  (b) the page was part of the *issued version this student actually
  receipted* ("收件回条").  Two students merely reusing the same draft text is
  detected and never counts as per-student proof.
* **One correction, minimal blast radius.**  A source-page correction revokes
  the page only for the tasks that cite it ("一次源页更正可能只让一个任务失去
  依据").  Unaffected students continue without redoing anything, but every
  continuation leaves an auditable environment + submitted-progress trail.
* **Submitted work is not relabelled.**  An exercise already handed to the
  academic office ("教务处") cannot become "another student's latest result"
  just because the directory was edited; a re-issue is a genuinely new task.
* **Both collection services stop offering a revoked page** ("被撤的页两种服务
  都不得再提供"), and the course desk never presents an amended copy as the
  original the class received.
* **One seat, ordered by evidence.**  Proof-complete in-class students go
  first; a pre-registered make-up student may use the seat only at that cell,
  and only after them.
* **Whole-environment freeze.**  If a page in a frozen environment was
  missing a required permission, *every* member waits for the whole
  environment to be re-granted.
* **Entrance gates.**  A new-case borrowing form ("借课单") is only issued
  when material, a valid teacher signature and an available seat are all
  present.  Material swapped for an unauthorized work layer, or a revoked
  teacher signature, each independently block actual issuance.

All facts are append-only, hash-chained ledger records.  Proofs are only ever
disclosed to the class processor ("本班处理人").  This is a policy/file-
permission simulation, not a real PKI or scheduling service.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import authz
from .authz import EffectiveGrant, apply_amendments, grant_from_handoff
from .disk import DiskImage
from .hashing import expand_page_ranges, sha256_text, utc_now_iso
from .intake import IntakeDesk
from .ledger import Ledger


class CourseError(RuntimeError):
    pass


# Continuation / lifecycle vocabulary ---------------------------------------
PASSED = "PASSED"
OPEN = "OPEN"
BLOCKED = "BLOCKED"

CONTINUE_ALL = "CAN_PROCEED_ALL"
BLOCKED_AT_CELL = "BLOCKED_AT_CELL"
NO_REQUIREMENTS = "NO_REQUIREMENTS"

AVAILABLE = "AVAILABLE"
REVOKED = "REVOKED"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
PERMISSION_MISSING = "PERMISSION_MISSING"

STUDENT = "student"
MAKEUP = "makeup"

PARTICIPANT_ROLES = {STUDENT, MAKEUP}

_DEFAULT_PROCESSOR = "class-coordinator"
_NAME_RE = re.compile(r"^[A-Za-z0-9_*][A-Za-z0-9_.:*\-]*$")


def _norm(value: Any) -> str:
    return str(value).strip()


class CourseDesk:
    """One classroom around one intake-backed source volume."""

    def __init__(self, course_dir: str | Path, *, class_processor: str = _DEFAULT_PROCESSOR):
        self.course_dir = Path(course_dir)
        self.course_dir.mkdir(parents=True, exist_ok=True)
        self.course_processor = _norm(class_processor)
        self.ledger = Ledger(self.course_dir)
        self.source_case_dir = self.course_dir / "source"
        self.intake_desk = IntakeDesk(self.source_case_dir)

    # ------------------------------------------------------------------
    # Ledger plumbing
    # ------------------------------------------------------------------
    @property
    def course_id(self) -> str:
        return self._intake()["payload"]["handoff"]["case_id"]

    def _intake(self) -> Dict[str, Any]:
        intake = self.intake_desk.ledger.latest("INTAKE")
        if intake is None:
            raise CourseError("classroom has no source intake yet")
        return intake

    def _append(self, record_type: str, payload: Dict[str, Any], actor: str) -> Dict[str, Any]:
        # Before the source is received, records still need a stable tag; once
        # the intake exists the tag becomes the source case id.
        intake = self.intake_desk.ledger.latest("INTAKE")
        tag = intake["payload"]["handoff"]["case_id"] if intake else "classroom-pending"
        return self.ledger.append(record_type, {**payload, "course_id": tag}, actor=actor)

    def _newest(self, record_type: str, predicate) -> Optional[Dict[str, Any]]:
        for record in reversed(self.ledger.find(record_type)):
            if predicate(record["payload"]):
                return record
        return None

    def _all(self, record_type: str, predicate=lambda payload: True) -> List[Dict[str, Any]]:
        return [r for r in self.ledger.find(record_type) if predicate(r["payload"])]

    # ------------------------------------------------------------------
    # Source set-up
    # ------------------------------------------------------------------
    def open_source(
        self,
        disk_root: str | Path,
        *,
        case_id: str,
        source: str,
        generation: str,
        signed_by: str,
        collection_mode: str,
        readable_blocks: List[str],
        page_ranges: Optional[List[str]],
        permissions: Optional[List[str]] = None,
        notes: str = "",
    ) -> Dict[str, Any]:
        if self.intake_desk.ledger.latest("INTAKE") is not None:
            raise CourseError("classroom source already received")
        result = self.intake_desk.receive(
            disk_root,
            case_id=case_id,
            source=source,
            generation=generation,
            signed_by=signed_by,
            collection_mode=collection_mode,
            investigator_id="*",
            readable_blocks=readable_blocks,
            page_ranges=page_ranges,
            permissions=permissions,
            notes=notes,
        )
        self._append(
            "COURSE_SOURCE_BOUND",
            {
                "handoff_id": result["intake_record"]["id"],
                "collection_mode": collection_mode,
                "source": source,
                "generation": generation,
            },
            actor="classroom",
        )
        return result

    # ------------------------------------------------------------------
    # Roster
    # ------------------------------------------------------------------
    def register_participant(self, person_id: str, *, role: str = STUDENT, note: str = "") -> Dict[str, Any]:
        person_id = _norm(person_id)
        if not _NAME_RE.match(person_id):
            raise CourseError(f"invalid participant id: {person_id!r}")
        if role not in PARTICIPANT_ROLES:
            raise CourseError("role must be 'student' or 'makeup'")
        if self._participant(person_id) is not None:
            return {"registered": False, "already": True}
        record = self._append(
            "ROSTER_REGISTERED",
            {"person_id": person_id, "role": role, "active": True, "note": note},
            actor="classroom",
        )
        return {"registered": True, "record": record}

    def _participants(self) -> List[Dict[str, Any]]:
        seen: Dict[str, Dict[str, Any]] = {}
        for record in self.ledger.find("ROSTER_REGISTERED"):
            payload = record["payload"]
            if payload.get("active", True) is False:
                continue
            seen[payload["person_id"]] = payload
        return list(seen.values())

    def _participant(self, person_id: str) -> Optional[Dict[str, Any]]:
        person_id = _norm(person_id)
        for person in self._participants():
            if person["person_id"] == person_id:
                return person
        return None

    def _require_participant(self, person_id: str, *, role: Optional[str] = None) -> Dict[str, Any]:
        person = self._participant(person_id)
        if person is None:
            raise CourseError(f"participant {person_id!r} is not registered")
        if role is not None and person["role"] != role:
            raise CourseError(f"{person_id!r} is {person['role']}, not {role}")
        return person

    # ------------------------------------------------------------------
    # Handout issuance and issued versions
    # ------------------------------------------------------------------
    def _intake_grant(self, handoff_id: Optional[str] = None) -> EffectiveGrant:
        intake = self._intake()
        if handoff_id is not None and handoff_id != intake["id"]:
            for record in self.intake_desk.ledger.find("INTAKE"):
                if record["id"] == handoff_id:
                    intake = record
                    break
        enriched = {**intake["payload"], "record_id": intake["id"]}
        return apply_amendments(
            grant_from_handoff(enriched, "*"), self.intake_desk.ledger.records(), "*"
        )

    def _course_page_events(self, page_id: str) -> List[Dict[str, Any]]:
        events = []
        for record_type in ("PAGE_REFERENCE_WITHDRAWN", "PAGE_REFERENCE_REAUTHORIZED"):
            for record in self.ledger.find(record_type):
                if record["payload"].get("page_id") == page_id:
                    events.append(record)
        events.sort(key=lambda r: r["seq"])
        return events

    def _page_license_state(self, page_id: str, service: str, *, task_id: Optional[str]) -> str:
        """Resolve a page's current license for a service, optionally task-scoped.

        Base authority comes from the source intake (live, derivable scope).
        Course-level withdrawals may be global (all tasks) or task-scoped
        (only the tasks that cite the page).  A *task-scoped* re-authorization
        restores the page for that task only; it does not put the page back on
        offer to a freshly-issued version for the whole class.
        """
        intake = self._intake()
        disk = DiskImage(intake["payload"]["vault_path"])
        grant = self._intake_grant()
        # Seeing a page's content at all needs read_raw_content, regardless of
        # the collection service; the station additionally must be able to
        # export a page-complete block.
        if page_id not in disk.pages or not grant.page_allowed(page_id):
            base = OUT_OF_SCOPE
        elif not grant.can(authz.READ_RAW_CONTENT):
            base = PERMISSION_MISSING
        elif not grant.block_allowed(disk.pages[page_id].block_id):
            base = OUT_OF_SCOPE
        else:
            base = AVAILABLE

        for event in self._course_page_events(page_id):
            payload = event["payload"]
            scope = payload.get("scope", "global")
            services = payload.get("services") or [authz.COW_MODE, authz.STATION_MODE]
            applies = service in services
            if scope == "task":
                applies = applies and task_id is not None and payload.get("task_id") == task_id
            if not applies:
                continue
            if event["type"] == "PAGE_REFERENCE_WITHDRAWN":
                base = REVOKED
            elif event["type"] == "PAGE_REFERENCE_REAUTHORIZED" and payload.get("full_permissions"):
                base = AVAILABLE
        return base

    def _globally_offered_page(self, page_id: str, service: str) -> bool:
        """Is a page part of a newly-issued version for this service?"""
        if not self._intake_grant().page_allowed(page_id):
            return False
        disk = DiskImage(self._intake()["payload"]["vault_path"])
        if page_id not in disk.pages:
            return False
        return self._page_license_state(page_id, service, task_id=None) == AVAILABLE

    def _build_issued_version(self, service: str, *, handoff_id: Optional[str] = None) -> Dict[str, Any]:
        intake = self._intake()
        disk = DiskImage(intake["payload"]["vault_path"])
        offered_pages = [p for p in sorted(disk.pages) if self._globally_offered_page(p, service)]
        page_hashes = {p: sha256_text(disk.read_page(p)["text"]) for p in offered_pages}
        version = {
            "handoff_id": handoff_id or intake["id"],
            "service": service,
            "source": intake["payload"]["handoff"]["source"],
            "generation": intake["payload"]["handoff"]["generation"],
            "signed_by": intake["payload"]["handoff"]["signed_by"],
            "manifest_sha256": intake["payload"]["manifest_sha256"],
            "directory_sha256": disk.directory_sha256,
            "issued_pages": offered_pages,
            "page_hashes": page_hashes,
            "issued_at": utc_now_iso(),
        }
        version["digest"] = sha256_text(
            json.dumps(version, ensure_ascii=False, sort_keys=True)
        )
        return version

    def issue_handout(
        self,
        *,
        handout_id: str,
        services: List[str],
        class_roster: List[str],
        issued_by: str,
        teacher_signed: bool = True,
        notes: str = "",
    ) -> Dict[str, Any]:
        """Distribute a scope-limited practice copy to a class."""
        if not teacher_signed:
            return {"issued": False, "status": "TEACHER_SIGNATURE_REQUIRED"}
        handout_id = _norm(handout_id)
        if self._find_handout(handout_id) is not None:
            raise CourseError(f"handout {handout_id!r} already exists")
        services = list(dict.fromkeys(services))
        if not services:
            raise CourseError("a handout must offer at least one collection service")
        for service in services:
            if service not in {authz.COW_MODE, authz.STATION_MODE}:
                raise CourseError(f"unknown collection service: {service}")
        roster = [_norm(p) for p in class_roster]
        for person_id in roster:
            self._require_participant(person_id)
        versions = {service: self._build_issued_version(service) for service in services}
        record = self._append(
            "HANDOUT_ISSUED",
            {
                "handout_id": handout_id,
                "handoff_id": self._intake()["id"],
                "services": services,
                "roster": roster,
                "issued_by": issued_by,
                "teacher_signed": True,
                "issued_versions": versions,
                "notes": notes,
                "is_new_task": True,
            },
            actor=issued_by,
        )
        return {"issued": True, "record": record}

    def _find_handout(self, handout_id: str) -> Optional[Dict[str, Any]]:
        handouts = self._all("HANDOUT_ISSUED", lambda p: p.get("handout_id") == _norm(handout_id))
        reissues = self._all("HANDOUT_REISSUED", lambda p: p.get("handout_id") == _norm(handout_id))
        handouts.extend(reissues)
        if not handouts:
            return None
        return max(handouts, key=lambda r: r["seq"])

    def _handout(self, handout_id: str) -> Dict[str, Any]:
        record = self._find_handout(handout_id)
        if record is None or not record["payload"].get("teacher_signed"):
            raise CourseError(f"no validly issued handout {handout_id!r}")
        return record

    def record_receipt(
        self, *, handout_id: str, person_id: str, service: str, returned_digest: str, signature: str = ""
    ) -> Dict[str, Any]:
        """Record a recipient's receipt ("收件回条") of the issued version."""
        person_id = _norm(person_id)
        self._require_participant(person_id)
        handout = self._handout(handout_id)
        if person_id not in handout["payload"]["roster"]:
            raise CourseError(f"{person_id} is not on handout {handout_id}'s roster")
        version = handout["payload"]["issued_versions"].get(service)
        if version is None:
            raise CourseError(f"handout {handout_id} did not offer service {service}")
        if _norm(returned_digest) != version["digest"]:
            record = self._append(
                "RECEIPT_REFUSED",
                {
                    "handout_id": handout["payload"]["handout_id"],
                    "person_id": person_id,
                    "service": service,
                    "returned_digest": _norm(returned_digest),
                    "expected_digest": version["digest"],
                },
                actor=person_id,
            )
            return {"receipt_recorded": False, "status": "RECEIPT_DIGEST_MISMATCH", "record": record}
        record = self._append(
            "RECEIPT_RECORDED",
            {
                "handout_id": handout["payload"]["handout_id"],
                "person_id": person_id,
                "service": service,
                "digest": version["digest"],
                "signature": signature,
            },
            actor=person_id,
        )
        return {"receipt_recorded": True, "record": record, "digest": version["digest"]}

    def _receipt(self, handout_id: str, person_id: str) -> Optional[Dict[str, Any]]:
        return self._newest(
            "RECEIPT_RECORDED",
            lambda p: p.get("handout_id") == _norm(handout_id) and p.get("person_id") == _norm(person_id),
        )

    def enter_course(self, *, person_id: str, handout_id: str, service: str) -> Dict[str, Any]:
        person_id = _norm(person_id)
        self._require_participant(person_id)
        handout = self._handout(handout_id)
        if person_id not in handout["payload"]["roster"]:
            raise CourseError(f"{person_id} is not on handout {handout_id}'s roster")
        receipt = self._receipt(handout_id, person_id)
        if receipt is None:
            return {"entered": False, "status": "RECEIPT_REQUIRED"}
        task_id = f"{person_id}:{handout['payload']['handout_id']}"
        if self._task_enter_record(person_id, handout_id) is not None:
            return {"entered": False, "status": "ALREADY_ENTERED", "task_id": task_id}
        record = self._append(
            "TASK_ENTERED",
            {
                "task_id": task_id,
                "person_id": person_id,
                "handout_id": handout["payload"]["handout_id"],
                "service": service,
                "receipt_record_id": receipt["id"],
                "received_digest": receipt["payload"]["digest"],
            },
            actor=person_id,
        )
        return {"entered": True, "task_id": task_id, "record": record}

    def _task_enter_record(self, person_id: str, handout_id: str) -> Optional[Dict[str, Any]]:
        ended = {
            r["payload"]["task_id"]
            for r in self._all("TASK_ENDED", lambda p: p.get("person_id") == _norm(person_id))
        }
        record = self._newest(
            "TASK_ENTERED",
            lambda p: p.get("person_id") == _norm(person_id) and p.get("handout_id") == _norm(handout_id),
        )
        if record is None or record["payload"]["task_id"] in ended:
            return None
        return record

    def _task_by_id(self, task_id: str) -> Dict[str, Any]:
        for record in reversed(self.ledger.find("TASK_ENTERED")):
            if record["payload"].get("task_id") == task_id:
                return record
        raise CourseError(f"no such task {task_id!r}")

    # ------------------------------------------------------------------
    # Cell requirements and submitted process
    # ------------------------------------------------------------------
    def set_cell_requirement(
        self,
        *,
        task_id: str,
        cell: int,
        page_id: Optional[str] = None,
        independent_source: bool = False,
    ) -> Dict[str, Any]:
        if not isinstance(cell, int) or cell < 1:
            raise CourseError("cell must be a positive integer")
        self._task_by_id(task_id)
        if page_id is None and not independent_source:
            raise CourseError("a dependent cell needs a page_id")
        record = self._append(
            "CELL_REQUIREMENT_SET",
            {
                "task_id": task_id,
                "cell": cell,
                "page_id": page_id,
                "independent_source": bool(independent_source),
            },
            actor="class-coordinator",
        )
        return record

    def _requirements(self, task_id: str) -> Dict[int, Dict[str, Any]]:
        reqs: Dict[int, Dict[str, Any]] = {}
        for record in self._all("CELL_REQUIREMENT_SET", lambda p: p.get("task_id") == task_id):
            reqs[int(record["payload"]["cell"])] = record["payload"]
        return reqs

    def submit_cell_process(
        self, *, task_id: str, cell: int, page_id: Optional[str], content: str, submitted_by: str
    ) -> Dict[str, Any]:
        task_enter = self._task_by_id(task_id)
        owner = task_enter["payload"]["person_id"]
        if _norm(submitted_by) != owner:
            raise CourseError("only the task owner may submit that task's process")
        if self._cell_process(task_id, cell) is not None:
            return {"accepted": False, "status": "CELL_ALREADY_SUBMITTED"}
        handout = self._handout(task_enter["payload"]["handout_id"])
        version = handout["payload"]["issued_versions"][task_enter["payload"]["service"]]
        if page_id is not None and page_id not in version["issued_pages"]:
            record = self._append(
                "CELL_PROCESS_REFUSED",
                {
                    "task_id": task_id,
                    "cell": cell,
                    "page_id": page_id,
                    "reason": "page absent from issued version the student received",
                },
                actor=owner,
            )
            return {"accepted": False, "status": "PAGE_NOT_IN_ISSUED_VERSION", "record": record}
        record = self._append(
            "CELL_PROCESS_SUBMITTED",
            {
                "task_id": task_id,
                "cell": cell,
                "page_id": page_id,
                "content": content,
                "content_sha256": sha256_text(content),
                "issued_page_sha256": version["page_hashes"].get(page_id) if page_id else None,
            },
            actor=owner,
        )
        return {"accepted": True, "status": "CELL_PROCESS_SUBMITTED", "record": record}

    def _cell_process(self, task_id: str, cell: int) -> Optional[Dict[str, Any]]:
        return self._newest(
            "CELL_PROCESS_SUBMITTED",
            lambda p: p.get("task_id") == task_id and p.get("cell") == cell,
        )

    def shared_draft_owners(self, *, task_id: str, cell: int) -> List[str]:
        """Owners (besides the task owner) who submitted byte-identical process."""
        process = self._cell_process(task_id, cell)
        if process is None:
            return []
        owner = self._task_by_id(task_id)["payload"]["person_id"]
        owners = []
        for record in self._all(
            "CELL_PROCESS_SUBMITTED",
            lambda p: p.get("cell") == cell
            and p.get("content_sha256") == process["payload"]["content_sha256"]
            and p.get("task_id") != task_id,
        ):
            other = self._task_by_id(record["payload"]["task_id"])["payload"]["person_id"]
            if other != owner:
                owners.append(other)
        return owners

    # ------------------------------------------------------------------
    # Page correction ("源页更正")
    # ------------------------------------------------------------------
    def withdraw_page_reference(
        self,
        *,
        page_id: str,
        scope: str = "global",
        services: Optional[List[str]] = None,
        task_id: Optional[str] = None,
        by: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Withdraw a page's authority for one task or for the whole class.

        A task-scoped withdrawal invalidates only the tasks that cite the page,
        so other students need not redo anything.
        """
        expand_page_ranges([page_id])
        if scope not in {"global", "task"}:
            raise CourseError("scope must be 'global' or 'task'")
        if scope == "task" and not task_id:
            raise CourseError("task scope requires a task_id")
        if scope == "task":
            self._task_by_id(task_id)
        services = services or [authz.COW_MODE, authz.STATION_MODE]
        # A withdrawn page must stop being offered by BOTH collection
        # services, so a service list cannot narrow a withdrawal.
        services = [authz.COW_MODE, authz.STATION_MODE]
        for service in services:
            if service not in {authz.COW_MODE, authz.STATION_MODE}:
                raise CourseError(f"unknown collection service: {service}")
        impacted = []
        if scope == "task":
            impacted = [task_id]
        else:
            for task_enter in self.ledger.find("TASK_ENTERED"):
                reqs = self._requirements(task_enter["payload"]["task_id"])
                if any(r.get("page_id") == page_id for r in reqs.values()):
                    impacted.append(task_enter["payload"]["task_id"])
        record = self._append(
            "PAGE_REFERENCE_WITHDRAWN",
            {
                "page_id": page_id,
                "scope": scope,
                "task_id": task_id,
                "services": services,
                "impacted_tasks": impacted,
                "by": by,
                "reason": reason,
            },
            actor=by,
        )
        return {"record": record, "impacted_tasks": impacted}

    def reauthorize_page_reference(
        self,
        *,
        page_id: str,
        version_id: str,
        scope: str = "task",
        task_id: Optional[str] = None,
        services: Optional[List[str]] = None,
        full_permissions: bool = True,
        by: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Grant a fresh (corrected) license for a page, optionally task-scoped.

        The course desk does *not* pretend the student received the corrected
        copy earlier; it records a confirmation that continuation uses the new
        version while the original receipt stays intact.
        """
        if scope == "task" and not task_id:
            raise CourseError("task scope requires a task_id")
        if not full_permissions:
            raise CourseError("a re-authorization must carry the full license")
        services = services or [authz.COW_MODE, authz.STATION_MODE]
        record = self._append(
            "PAGE_REFERENCE_REAUTHORIZED",
            {
                "page_id": page_id,
                "scope": scope,
                "task_id": task_id,
                "version_id": version_id,
                "services": services,
                "full_permissions": True,
                "by": by,
                "reason": reason,
            },
            actor=by,
        )
        confirmation = self._append(
            "CORRECTION_CONFIRMED",
            {
                "page_id": page_id,
                "scope": scope,
                "task_id": task_id,
                "version_id": version_id,
                "submitted_work_relabelled_as_original": False,
                "note": "continuation uses the corrected license; prior receipts and "
                "submitted progress are preserved unaltered",
            },
            actor=by,
        )
        return {"record": record, "confirmation": confirmation}

    def page_status(self, page_id: str, service: str, *, task_id: Optional[str] = None) -> str:
        return self._page_license_state(page_id, service, task_id=task_id)

    def page_offered_by_any_service(self, page_id: str) -> Dict[str, str]:
        """A revoked page must be refused by *both* collection services."""
        return {
            authz.COW_MODE: self._page_license_state(page_id, authz.COW_MODE, task_id=None),
            authz.STATION_MODE: self._page_license_state(page_id, authz.STATION_MODE, task_id=None),
        }

    # ------------------------------------------------------------------
    # Independent continuation audit
    # ------------------------------------------------------------------
    def _page_received(
        self, person_id: str, handout_id: str, page_id: Optional[str]
    ) -> bool:
        task_enter = self._task_enter_record(person_id, handout_id)
        receipt = self._receipt(handout_id, person_id)
        if task_enter is None or receipt is None or page_id is None:
            return False
        handout = self._handout(handout_id)
        service = task_enter["payload"]["service"]
        version = handout["payload"]["issued_versions"].get(service)
        if version is None or receipt["payload"]["digest"] != version["digest"]:
            return False
        return page_id in version["issued_pages"]

    def audit_person(self, person_id: str, handout_id: str) -> Dict[str, Any]:
        """Inspect how far one student's task may continue.

        Independent sources of truth: the handout intake ("本次接盘"), the live
        derivable scope ("可派生范围"), the actual issued version ("实际发出的
        版本") and the recipient's receipt ("收件回条").
        """
        person_id = _norm(person_id)
        task_enter = self._task_enter_record(person_id, handout_id)
        handout = self._handout(handout_id)
        receipt = self._receipt(handout_id, person_id)
        service = task_enter["payload"]["service"] if task_enter else authz.COW_MODE
        version = handout["payload"]["issued_versions"].get(service)
        reqs = self._requirements(task_enter["payload"]["task_id"]) if task_enter else {}
        cells = []
        for cell_no in sorted(reqs):
            req = reqs[cell_no]
            page_id = req.get("page_id")
            independent = bool(req.get("independent_source"))
            if independent:
                licensed = True
                received = True
                detail = "independent source; authorization remains valid"
            else:
                licensed = self._page_license_state(page_id, service, task_id=task_enter["payload"]["task_id"]) == AVAILABLE
                received = self._page_received(person_id, handout_id, page_id)
                detail = self._license_detail(page_id, service, task_id=task_enter["payload"]["task_id"])
            process = self._cell_process(task_enter["payload"]["task_id"], cell_no) if task_enter else None
            if process is not None:
                continuation = PASSED
            elif licensed and received:
                continuation = OPEN
            else:
                continuation = BLOCKED
                if not licensed:
                    detail = self._license_detail(page_id, service, task_id=task_enter["payload"]["task_id"])
                elif not received:
                    detail = "page was not part of the issued version this student receipted"
            cells.append(
                {
                    "cell": cell_no,
                    "page_id": page_id,
                    "independent_source": independent,
                    "page_still_authorized": licensed,
                    "page_in_received_version": received,
                    "process_submitted": process is not None,
                    "continuation": continuation,
                    "detail": detail,
                }
            )
        first_blocked = next((c["cell"] for c in cells if c["continuation"] == BLOCKED), None)
        if not cells:
            status = NO_REQUIREMENTS
        elif first_blocked is None:
            status = CONTINUE_ALL
        else:
            status = BLOCKED_AT_CELL
        receipt_status = "MISSING"
        if receipt is not None:
            receipt_status = (
                "RECEIVED"
                if version is not None and receipt["payload"]["digest"] == version["digest"]
                else "DIGEST_MISMATCH"
            )
        return {
            "person_id": person_id,
            "handout_id": handout["payload"]["handout_id"],
            "service": service,
            "entered": task_enter is not None,
            "task_id": task_enter["payload"]["task_id"] if task_enter else None,
            "receipt_status": receipt_status,
            "issued_version_digest": version["digest"] if version else None,
            "issued_pages": sorted(version["issued_pages"]) if version else [],
            "cells": cells,
            "continuation_status": status,
            "first_blocked_cell": first_blocked,
            "shared_draft_cells": (
                {
                    str(c["cell"]): self.shared_draft_owners(task_id=task_enter["payload"]["task_id"], cell=c["cell"])
                    for c in cells
                    if self.shared_draft_owners(task_id=task_enter["payload"]["task_id"], cell=c["cell"])
                }
                if task_enter
                else {}
            ),
        }

    def _license_detail(self, page_id: Optional[str], service: str, *, task_id: Optional[str]) -> str:
        if page_id is None:
            return "no page cited"
        state = self._page_license_state(page_id, service, task_id=task_id)
        return {
            AVAILABLE: "page authorized and derivable",
            REVOKED: "page authorization withdrawn",
            OUT_OF_SCOPE: "page not declared in this intake",
            PERMISSION_MISSING: "service lacks the permission required to offer this page",
        }.get(state, state)

    # ------------------------------------------------------------------
    # Practice seat
    # ------------------------------------------------------------------
    def _seat_events(self) -> List[Dict[str, Any]]:
        records = [
            ("OCCUPY", r)
            for r in self.ledger.find("SEAT_OCCUPY")
        ] + [("RELEASE", r) for r in self.ledger.find("SEAT_RELEASE")]
        records.sort(key=lambda item: item[1]["seq"])
        return records

    def seat_holder(self) -> Optional[Dict[str, Any]]:
        holder = None
        for kind, record in self._seat_events():
            if kind == "OCCUPY":
                holder = record
            else:
                holder = None
        return holder

    def request_seat(
        self,
        *,
        person_id: str,
        handout_id: Optional[str],
        cell: int,
        claimed_priority: bool = True,
    ) -> Dict[str, Any]:
        person = self._require_participant(person_id)
        live_proof = False
        in_class = False
        if person["role"] == MAKEUP:
            tier = 2  # may use the seat only at the designated cell, after others
        else:
            if handout_id is not None:
                live_proof = self._has_live_proof(person_id, handout_id)
                in_class = self._task_enter_record(person_id, handout_id) is not None
            tier = 0 if (live_proof and in_class) else (1 if live_proof else 2)
        request_id = f"SEATREQ-{len(self.ledger.find('SEAT_REQUEST')) + 1:06d}"
        record = self._append(
            "SEAT_REQUEST",
            {
                "request_id": request_id,
                "person_id": _norm(person_id),
                "role": person["role"],
                "handout_id": _norm(handout_id) if handout_id else None,
                "cell": cell,
                "tier": tier,
                "live_proof": live_proof,
                "in_class": in_class,
                "claimed_priority": claimed_priority,
                "fulfilled_by": None,
            },
            actor=_norm(person_id),
        )
        return {"queued": True, "request_id": request_id, "tier": tier, "live_proof": live_proof, "record": record}

    def _has_live_proof(self, person_id: str, handout_id: str) -> bool:
        task_enter = self._task_enter_record(person_id, handout_id)
        if task_enter is None or self._receipt(handout_id, person_id) is None:
            return False
        service = task_enter["payload"]["service"]
        task_id = task_enter["payload"]["task_id"]
        for req in self._requirements(task_id).values():
            if req.get("independent_source"):
                continue
            page_id = req.get("page_id")
            if self._page_license_state(page_id, service, task_id=task_id) != AVAILABLE:
                return False
            if not self._page_received(person_id, handout_id, page_id):
                return False
        return True

    def _fulfilled_request_ids(self) -> set[str]:
        return {
            r["payload"]["from_request"]
            for r in self.ledger.find("SEAT_OCCUPY")
            if r["payload"].get("from_request")
        }

    def _pending_requests(self) -> List[Dict[str, Any]]:
        fulfilled = self._fulfilled_request_ids()
        withdrawn = {r["payload"]["person_id"] for r in self._all("SEAT_WITHDRAW", lambda p: True)}
        pending = []
        for request in self.ledger.find("SEAT_REQUEST"):
            payload = request["payload"]
            if payload.get("request_id") in fulfilled:
                continue
            # A later withdrawal from the same person cancels their earlier
            # queued request unless they asked again *after* the withdrawal.
            if payload.get("person_id") in withdrawn:
                last_withdraw = max(
                    (r["seq"] for r in self._all("SEAT_WITHDRAW", lambda p: p.get("person_id") == payload.get("person_id"))),
                    default=0,
                )
                if request["seq"] < last_withdraw:
                    continue
            pending.append(request)
        return pending

    def assign_seat(self, *, cell: int, by: str = "class-coordinator") -> Dict[str, Any]:
        holder = self.seat_holder()
        if holder is not None:
            return {"assigned": False, "status": "SEAT_OCCUPIED", "holder": holder["payload"]["person_id"]}
        pending = self._pending_requests()
        # The make-up seat is only usable at the designated cell and never
        # ahead of a proof-complete in-class student.
        eligible = []
        for request in pending:
            payload = request["payload"]
            if payload.get("role") == MAKEUP and payload.get("cell") != cell:
                continue
            eligible.append(request)
        if not eligible:
            return {"assigned": False, "status": "NO_PENDING_REQUESTS"}
        chosen = sorted(eligible, key=lambda r: (int(r["payload"]["tier"]), r["seq"]))[0]
        record = self._append(
            "SEAT_OCCUPY",
            {
                "person_id": chosen["payload"]["person_id"],
                "role": chosen["payload"]["role"],
                "cell": cell,
                "tier": chosen["payload"]["tier"],
                "from_request": chosen["payload"]["request_id"],
            },
            actor=by,
        )
        return {
            "assigned": True,
            "status": "SEAT_ASSIGNED",
            "person_id": chosen["payload"]["person_id"],
            "role": chosen["payload"]["role"],
            "cell": cell,
            "tier": chosen["payload"]["tier"],
            "request_id": chosen["payload"]["request_id"],
            "record": record["id"],
        }

    def withdraw_seat(self, *, person_id: str) -> Dict[str, Any]:
        record = self._append("SEAT_WITHDRAW", {"person_id": _norm(person_id)}, actor=_norm(person_id))
        return {"withdrawn": True, "record": record}

    def release_seat(self, *, by: str = "class-coordinator", reason: str = "") -> Dict[str, Any]:
        holder = self.seat_holder()
        if holder is None:
            return {"released": False, "status": "SEAT_EMPTY"}
        record = self._append(
            "SEAT_RELEASE",
            {"person_id": holder["payload"]["person_id"], "reason": reason},
            actor=by,
        )
        return {"released": True, "person_id": holder["payload"]["person_id"], "record": record}

    def who_got_the_seat(self) -> Dict[str, Any]:
        holder = self.seat_holder()
        history = [
            {
                "person_id": r["payload"]["person_id"],
                "role": r["payload"].get("role"),
                "cell": r["payload"].get("cell"),
                "tier": r["payload"].get("tier"),
                "seq": r["seq"],
            }
            for r in self.ledger.find("SEAT_OCCUPY")
        ]
        return {
            "current_holder": holder["payload"]["person_id"] if holder else None,
            "current_cell": holder["payload"].get("cell") if holder else None,
            "history": history,
        }

    def plan_cell_three_seat(
        self, *, task_ids: List[str], makeup_person_id: str
    ) -> Dict[str, Any]:
        """Order the single seat at cell 3 by evidence, makeup last."""
        self._require_participant(makeup_person_id, role=MAKEUP)
        order = []
        for task_id in task_ids:
            task_enter = self._task_by_id(task_id)
            handout = self._handout(task_enter["payload"]["handout_id"])
            audit = self.audit_person(task_enter["payload"]["person_id"], handout["payload"]["handout_id"])
            proof = audit["receipt_status"] == "RECEIVED" and audit["entered"]
            tier = 0 if proof and audit["continuation_status"] != BLOCKED_AT_CELL else (
                1 if audit["continuation_status"] != BLOCKED_AT_CELL else 2
            )
            order.append((tier, task_id, task_enter["payload"]["person_id"], audit["continuation_status"]))
        order.sort(key=lambda item: (item[0], item[1]))
        return {
            "order": [
                {"tier": t, "task_id": tid, "person_id": pid, "status": st}
                for t, tid, pid, st in order
            ],
            "makeup_person_id": _norm(makeup_person_id),
            "makeup_slot": "after all proof-complete in-class students; cell 3 only",
        }

    # ------------------------------------------------------------------
    # Cohort freeze
    # ------------------------------------------------------------------
    def freeze_cohort(
        self,
        *,
        freeze_id: str,
        handout_id: str,
        service: str,
        members: List[str],
        by: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        handout = self._handout(handout_id)
        version = handout["payload"]["issued_versions"].get(service)
        if version is None:
            raise CourseError(f"handout {handout_id} did not offer service {service}")
        members = [_norm(m) for m in members]
        for person_id in members:
            self._require_participant(person_id)
            receipt = self._receipt(handout_id, person_id)
            if receipt is None or receipt["payload"]["digest"] != version["digest"]:
                raise CourseError(f"freeze member {person_id} lacks a matching receipt")
        record = self._append(
            "COHORT_FROZEN",
            {
                "freeze_id": _norm(freeze_id),
                "handout_id": handout["payload"]["handout_id"],
                "service": service,
                "version_digest": version["digest"],
                "members": members,
                "by": by,
                "reason": reason,
            },
            actor=by,
        )
        return {"record": record}

    def _freeze(self, freeze_id: str) -> Dict[str, Any]:
        record = self._newest("COHORT_FROZEN", lambda p: p.get("freeze_id") == _norm(freeze_id))
        if record is None:
            raise CourseError(f"no freeze {freeze_id!r}")
        return record

    def freeze_missing_permission(
        self,
        *,
        freeze_id: str,
        page_id: str,
        service: str,
        missing_permission: str,
        by: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        freeze = self._freeze(freeze_id)
        record = self._append(
            "FREEZE_VOIDED",
            {
                "freeze_id": _norm(freeze_id),
                "handout_id": freeze["payload"]["handout_id"],
                "page_id": page_id,
                "service": service,
                "missing_permission": missing_permission,
                "affected_members": list(freeze["payload"]["members"]),
                "by": by,
                "reason": reason,
            },
            actor=by,
        )
        return {"record": record}

    def freeze_status(self, freeze_id: str) -> Dict[str, Any]:
        freeze = self._freeze(freeze_id)
        void = self._newest("FREEZE_VOIDED", lambda p: p.get("freeze_id") == _norm(freeze_id))
        regrant = self._newest("COHORT_REGRANTED", lambda p: p.get("freeze_id") == _norm(freeze_id))
        thaw = self._newest("COHORT_THAWED", lambda p: p.get("freeze_id") == _norm(freeze_id))
        if void is not None and regrant is None:
            state = "VOIDED_AWAITING_WHOLE_ENVIRONMENT_REGRANT"
        elif thaw is not None:
            state = "CLOSED"
        elif void is not None:
            state = "REGRANTED"
        else:
            state = "ACTIVE"
        return {
            "freeze_id": _norm(freeze_id),
            "state": state,
            "frozen_version_digest": freeze["payload"]["version_digest"],
            "members": freeze["payload"]["members"],
            "voided": void is not None,
            "void_reason": void["payload"] if void else None,
            "comparison_available": void is not None and regrant is not None,
        }

    def can_continue_in_freeze(self, *, freeze_id: str, person_id: str) -> Dict[str, Any]:
        status = self.freeze_status(freeze_id)
        self._require_participant(person_id)
        if status["state"] == "VOIDED_AWAITING_WHOLE_ENVIRONMENT_REGRANT":
            return {
                "may_continue": False,
                "reason": "a page in the frozen environment lacked a required permission; "
                "every member waits until the whole environment is re-granted",
                "affected_members": status["members"],
            }
        return {"may_continue": True, "reason": f"environment state: {status['state']}"}

    def regrant_whole_environment(
        self,
        *,
        freeze_id: str,
        page_id: str,
        by: str,
        add_permissions: List[str],
        reason: str = "",
    ) -> Dict[str, Any]:
        status = self.freeze_status(freeze_id)
        if status["state"] != "VOIDED_AWAITING_WHOLE_ENVIRONMENT_REGRANT":
            raise CourseError("environment is not awaiting a whole re-grant")
        amendment = self.intake_desk.amend_authorization(
            target_investigator="*",
            authorized_by=by,
            reason=reason or f"whole-environment re-grant for {page_id}",
            add_permissions=add_permissions,
        )
        record = self._append(
            "COHORT_REGRANTED",
            {
                "freeze_id": _norm(freeze_id),
                "page_id": page_id,
                "amendment_id": amendment["id"],
                "add_permissions": list(add_permissions),
                "by": by,
            },
            actor=by,
        )
        return {"amendment": amendment, "record": record}

    def thaw_cohort(self, *, freeze_id: str, by: str) -> Dict[str, Any]:
        record = self._append("COHORT_THAWED", {"freeze_id": _norm(freeze_id)}, actor=by)
        return {"record": record}

    # ------------------------------------------------------------------
    # Academic office and submitted progress
    # ------------------------------------------------------------------
    def _submission(self, task_id: str) -> Optional[Dict[str, Any]]:
        latest = self._newest("SUBMISSION", lambda p: p.get("task_id") == task_id)
        if latest is None:
            return None
        status_overrides = self._all("SUBMISSION_STATUS", lambda p: p.get("task_id") == task_id)
        if status_overrides:
            override = max(status_overrides, key=lambda r: r["seq"])
            return {**latest, "payload": {**latest["payload"], "status": override["payload"]["status"]}}
        return latest

    def submit_progress(
        self,
        *,
        task_id: str,
        as_student: Optional[str] = None,
        hand_to_academic_office: bool = True,
    ) -> Dict[str, Any]:
        task_enter = self._task_by_id(task_id)
        owner = task_enter["payload"]["person_id"]
        target = _norm(as_student) if as_student is not None else owner
        handout = self._handout(task_enter["payload"]["handout_id"])
        service = task_enter["payload"]["service"]

        if target != owner:
            record = self._append(
                "SUBMISSION_REFUSED",
                {
                    "task_id": task_id,
                    "person_id": owner,
                    "reason": "an exercise already submitted cannot be relabelled as "
                    "another student's latest result",
                    "attempted_recipient": target,
                },
                actor=owner,
            )
            return {"submitted": False, "status": "CANNOT_RELABEL_AS_ANOTHER_STUDENT", "record": record}

        if self._submission(task_id) is not None and self._submission(task_id)["payload"]["status"] != "withdrawn":
            existing = self._submission(task_id)
            return {"submitted": False, "status": "ALREADY_SUBMITTED", "submission_record": existing["id"]}

        reqs = self._requirements(task_id)
        involved_pages = [
            r.get("page_id")
            for r in reqs.values()
            if r.get("page_id") and not r.get("independent_source")
        ]
        shared = {
            str(cell): self.shared_draft_owners(task_id=task_id, cell=cell)
            for cell in reqs
            if self.shared_draft_owners(task_id=task_id, cell=cell)
        }
        if shared:
            record = self._append(
                "SUBMISSION_REFUSED",
                {
                    "task_id": task_id,
                    "person_id": owner,
                    "reason": "multi-person use of one draft is not per-student receipt "
                    " of a real issued page",
                    "shared_draft_cells": shared,
                },
                actor=owner,
            )
            return {"submitted": False, "status": "SHARED_DRAFT_NOT_PER_STUDENT_PROOF", "record": record, "shared_draft": shared}

        dead = [
            page
            for page in involved_pages
            if self._page_license_state(page, service, task_id=task_id) != AVAILABLE
        ]
        if dead:
            record = self._append(
                "SUBMISSION_REFUSED",
                {
                    "task_id": task_id,
                    "person_id": owner,
                    "reason": "task depends on a page whose authorization is no longer live",
                    "dead_pages": dead,
                },
                actor=owner,
            )
            return {"submitted": False, "status": "SOURCE_PAGE_NOT_LIVE", "record": record, "dead_pages": dead}

        record = self._append(
            "SUBMISSION",
            {
                "task_id": task_id,
                "person_id": owner,
                "handout_id": handout["payload"]["handout_id"],
                "service": service,
                "involved_pages": involved_pages,
                "handed_to_academic_office": hand_to_academic_office,
                "status": "submitted",
                "treat_as_latest_for": owner,
            },
            actor=owner,
        )
        return {"submitted": True, "status": "SUBMITTED", "submission_record": record["id"]}

    def withdraw_submission(self, *, task_id: str, by: str) -> Dict[str, Any]:
        submission = self._submission(task_id)
        if submission is None or submission["payload"]["status"] in {"withdrawn"}:
            raise CourseError("no withdrawable submission")
        record = self._append(
            "SUBMISSION_STATUS",
            {"task_id": task_id, "submission_id": submission["id"], "status": "withdrawn", "by": by},
            actor=by,
        )
        return {"withdrawn": True, "record": record}

    def academic_office_view(self) -> Dict[str, Any]:
        """What the academic office actually holds, per task."""
        held = {}
        for submission in self.ledger.find("SUBMISSION"):
            task_id = submission["payload"]["task_id"]
            held[task_id] = self._submission(task_id)
        return {
            "held": [
                {
                    "task_id": task_id,
                    "person_id": rec["payload"]["person_id"],
                    "status": rec["payload"]["status"],
                    "submission_record": rec["id"],
                    "handed_to_academic_office": rec["payload"].get("handed_to_academic_office", False),
                }
                for task_id, rec in held.items()
            ]
        }

    # ------------------------------------------------------------------
    # Re-issue ("办理重领")
    # ------------------------------------------------------------------
    def reissue_handout(
        self,
        *,
        new_handout_id: str,
        source_handout_id: str,
        person_ids: List[str],
        issued_by: str,
        teacher_signed: bool = True,
        reason: str = "",
    ) -> Dict[str, Any]:
        if not teacher_signed:
            return {"issued": False, "status": "TEACHER_SIGNATURE_REQUIRED"}
        source = self._handout(source_handout_id)
        if self._find_handout(new_handout_id) is not None:
            raise CourseError(f"handout {new_handout_id!r} already exists")
        person_ids = [_norm(p) for p in person_ids]
        for person_id in person_ids:
            self._require_participant(person_id)
            if person_id not in source["payload"]["roster"]:
                raise CourseError(f"{person_id} was not on the original handout")
        services = source["payload"]["services"]
        versions = {service: self._build_issued_version(service) for service in services}
        record = self._append(
            "HANDOUT_REISSUED",
            {
                "handout_id": _norm(new_handout_id),
                "source_handout_id": source["payload"]["handout_id"],
                "handoff_id": self._intake()["id"],
                "services": services,
                "roster": person_ids,
                "issued_by": issued_by,
                "teacher_signed": True,
                "issued_versions": versions,
                "reason": reason,
                "is_new_task": True,
                "relabel_of_submitted": False,
            },
            actor=issued_by,
        )
        ended = []
        for person_id in person_ids:
            task_enter = self._task_enter_record(person_id, source["payload"]["handout_id"])
            if task_enter is None:
                continue
            prior_submission = self._submission(task_enter["payload"]["task_id"])
            ended.append(
                self._append(
                    "TASK_ENDED",
                    {
                        "task_id": task_enter["payload"]["task_id"],
                        "person_id": person_id,
                        "new_handout_id": _norm(new_handout_id),
                        "submitted_work_preserved_at_office": bool(prior_submission),
                        "prior_submission_id": prior_submission["id"] if prior_submission else None,
                    },
                    actor=issued_by,
                )
            )
        return {"issued": True, "record": record, "ended_tasks": ended}

    # ------------------------------------------------------------------
    # Admission and actual processing
    # ------------------------------------------------------------------
    def decide_cell_admission(
        self, *, task_id: str, cell: int, person_id: str, seat_available: bool
    ) -> Dict[str, Any]:
        task_enter = self._task_by_id(task_id)
        if task_enter["payload"]["person_id"] != _norm(person_id):
            raise CourseError("admission is decided for the task owner only")
        handout = self._handout(task_enter["payload"]["handout_id"])
        audit = self.audit_person(person_id, handout["payload"]["handout_id"])
        row = next((c for c in audit["cells"] if c["cell"] == cell), None)
        if row is None:
            return {"admitted": False, "status": "NO_CELL_REQUIREMENT", "cell": cell}
        prior_ok = all(
            c["continuation"] == PASSED for c in audit["cells"] if c["cell"] < cell
        )
        if not seat_available:
            return {"admitted": False, "status": "SEAT_CLOSED", "cell": cell, "can_reschedule": True}
        if not prior_ok:
            return {"admitted": False, "status": "PRIOR_CELL_NOT_PASSED", "cell": cell}
        if row["continuation"] == BLOCKED:
            return {"admitted": False, "status": "CELL_BLOCKED", "cell": cell, "detail": row["detail"]}
        if row["continuation"] == PASSED:
            return {"admitted": True, "status": "ALREADY_PASSED", "cell": cell}
        return {
            "admitted": True,
            "status": "ADMITTED",
            "cell": cell,
            "proof_complete": audit["receipt_status"] == "RECEIVED" and audit["entered"],
        }

    def process_actual(
        self,
        *,
        person_id: str,
        handout_id: str,
        cell: int,
        seat_available: bool,
        by: str = "class-coordinator",
    ) -> Dict[str, Any]:
        """Handle a person's actual submitted progress, admission and arrears."""
        person_id = _norm(person_id)
        handout = self._handout(handout_id)
        task_enter = self._task_enter_record(person_id, handout_id)
        audit = self.audit_person(person_id, handout_id)
        row = next((c for c in audit["cells"] if c["cell"] == cell), None)
        submission = self._submission(task_enter["payload"]["task_id"]) if task_enter else None

        accepted = None
        if submission is not None:
            accepted = {
                "submission_record": submission["id"],
                "status": submission["payload"]["status"],
                "kept_as": "previously submitted progress",
            }
        arrears: List[str] = []
        can_reschedule = False
        if not seat_available:
            can_reschedule = True
            arrears.append("reschedule_when_seat_reopens")
        if row is None:
            arrears.append("cell_has_no_requirement")
        elif row["continuation"] == BLOCKED:
            arrears.append("blocked_page_must_be_redone_or_reissued")
            if submission is not None:
                can_reschedule = True
        elif row["continuation"] == OPEN and seat_available:
            arrears.append("perform_cell_now")

        admission = self.decide_cell_admission(
            task_id=task_enter["payload"]["task_id"],
            cell=cell,
            person_id=person_id,
            seat_available=seat_available,
        ) if task_enter else {"admitted": False, "status": "NO_TASK"}
        record = self._append(
            "ACTUAL_PROCESSED",
            {
                "person_id": person_id,
                "handout_id": handout["payload"]["handout_id"],
                "cell": cell,
                "accepted_prior_submission": accepted,
                "admission": admission,
                "arrears": arrears,
                "can_reschedule": can_reschedule,
                "continuation_status": audit["continuation_status"],
                "seat_available": seat_available,
                "seat_holder": (self.seat_holder() or {}).get("payload", {}).get("person_id"),
                "by": by,
            },
            actor=by,
        )
        return {
            "person_id": person_id,
            "handout_id": handout["payload"]["handout_id"],
            "cell": cell,
            "accepted_prior_submission": accepted,
            "admission": admission,
            "arrears": arrears,
            "can_reschedule": can_reschedule,
            "continuation_status": audit["continuation_status"],
            "record": record["id"],
        }

    def register_assistant(
        self, assistant_id: str, *, scope: List[str], note: str = ""
    ) -> Dict[str, Any]:
        """Record which parts of the class an assistant (助教) may take over.

        ``scope`` is a list of the class operations the assistant is trusted
        for (e.g. ``seat``, ``admission``, ``submission``, ``farewell``).
        """
        assistant_id = _norm(assistant_id)
        if not _NAME_RE.match(assistant_id):
            raise CourseError(f"invalid assistant id: {assistant_id!r}")
        record = self._append(
            "ASSISTANT_REGISTERED",
            {"assistant_id": assistant_id, "scope": list(scope), "note": note, "active": True},
            actor="classroom",
        )
        return {"registered": True, "record": record}

    def assistant_scope(self, assistant_id: str) -> Dict[str, Any]:
        record = self._newest("ASSISTANT_REGISTERED", lambda p: p.get("assistant_id") == _norm(assistant_id))
        if record is None:
            return {"registered": False, "scope": []}
        revoked = self._newest(
            "ASSISTANT_SCOPE_REVOKED", lambda p: p.get("assistant_id") == _norm(assistant_id)
        )
        active = record["payload"].get("active", True) and revoked is None
        return {"registered": True, "active": active, "scope": list(record["payload"]["scope"])}

    def hand_over_to_assistant(
        self, *, assistant_id: str, operations: List[str], by: str
    ) -> Dict[str, Any]:
        """A TA may only take over operations within their registered scope."""
        scope = self.assistant_scope(assistant_id)
        if not scope["active"]:
            raise CourseError(f"assistant {assistant_id!r} is not active")
        allowed = set(scope["scope"])
        blocked = [op for op in operations if op not in allowed]
        if blocked:
            record = self._append(
                "ASSISTANT_HANDOVER_REFUSED",
                {"assistant_id": _norm(assistant_id), "requested": list(operations), "blocked": blocked, "by": by},
                actor=by,
            )
            return {"handed_over": False, "status": "OUT_OF_ASSISTANT_SCOPE", "blocked": blocked, "record": record}
        record = self._append(
            "ASSISTANT_HANDOVER",
            {"assistant_id": _norm(assistant_id), "operations": list(operations), "by": by},
            actor=by,
        )
        return {"handed_over": True, "operations": list(operations), "record": record}

    def confirm_minimal_continuation(self, *, task_id: str, cells: List[int], by: str) -> Dict[str, Any]:
        """Confirm the smallest affected task may continue (others untouched).

        Records, per task, the exact environment (manifest + handout/issued
        version) and the previously submitted progress, so an auditor can
        check every continuation without re-running anything.
        """
        task_enter = self._task_by_id(task_id)
        handout_id = task_enter["payload"]["handout_id"]
        handout = self._handout(handout_id)
        service = task_enter["payload"]["service"]
        version = handout["payload"]["issued_versions"][service]
        audit = self.audit_person(task_enter["payload"]["person_id"], handout_id)
        rows = {c["cell"]: c for c in audit["cells"]}
        unresolved = [c for c in cells if rows.get(c, {}).get("continuation") == BLOCKED]
        if unresolved:
            return {"confirmed": False, "status": "CELLS_STILL_BLOCKED", "cells": unresolved}
        submission = self._submission(task_id)
        record = self._append(
            "MINIMAL_CONTINUATION_CONFIRMED",
            {
                "task_id": task_id,
                "person_id": task_enter["payload"]["person_id"],
                "handout_id": handout["payload"]["handout_id"],
                "cells": list(cells),
                "environment": {
                    "handoff_id": self._intake()["id"],
                    "manifest_sha256": self._intake()["payload"]["manifest_sha256"],
                    "issued_version_digest": version["digest"],
                    "service": service,
                },
                "submitted_progress": (
                    {
                        "submission_record": submission["id"],
                        "status": submission["payload"]["status"],
                    }
                    if submission
                    else None
                ),
                "unaffected_students_need_no_redo": True,
                "by": by,
            },
            actor=by,
        )
        return {"confirmed": True, "record": record["id"], "environment": record["payload"]["environment"]}

    # ------------------------------------------------------------------
    # New-case borrowing form ("借课单") and entrance gates
    # ------------------------------------------------------------------
    def _material_state(self) -> Dict[str, Any]:
        record = self._newest("MATERIAL_STATE_SET", lambda p: True)
        if record is None:
            return {"authorized": True, "description": "original seized volume"}
        return record["payload"]

    def set_material_state(self, *, authorized: bool, description: str, by: str = "intake-desk") -> Dict[str, Any]:
        record = self._append(
            "MATERIAL_STATE_SET",
            {"authorized": bool(authorized), "description": description},
            actor=by,
        )
        return {"record": record, "authorized": bool(authorized)}

    def restore_material(self, *, by: str = "intake-desk") -> Dict[str, Any]:
        return self.set_material_state(authorized=True, description="restored seized volume", by=by)

    def _teacher_signed(self, handout_id: str) -> bool:
        record = self._find_handout(handout_id)
        if record is None:
            return False
        revoked = self._newest(
            "TEACHER_SIGNATURE_REVOKED",
            lambda p: p.get("handout_id") == record["payload"]["handout_id"],
        )
        return bool(record["payload"].get("teacher_signed")) and revoked is None

    def revoke_teacher_signature(self, *, handout_id: str, by: str, reason: str = "") -> Dict[str, Any]:
        record = self._find_handout(handout_id)
        if record is None:
            raise CourseError(f"no handout {handout_id!r}")
        appended = self._append(
            "TEACHER_SIGNATURE_REVOKED",
            {"handout_id": record["payload"]["handout_id"], "by": by, "reason": reason},
            actor=by,
        )
        return {"record": appended, "teacher_signed": False}

    def entrance_gates(
        self,
        *,
        handout_id: Optional[str],
        material_present: bool,
        teacher_signature_valid: bool,
        seat_available: bool,
    ) -> Dict[str, Any]:
        """Evaluate the three entrance gates; all must be satisfiable."""
        material_authorized = bool(self._material_state()["authorized"])
        teacher_ok = bool(teacher_signature_valid) and (
            self._teacher_signed(handout_id) if handout_id else bool(teacher_signature_valid)
        )
        problems = []
        if not material_present:
            problems.append("MATERIAL_MISSING")
        elif not material_authorized:
            problems.append("MATERIAL_UNAUTHORIZED_WORK_LAYER")
        if not teacher_ok:
            problems.append("TEACHER_SIGNATURE_INVALID")
        if not seat_available:
            problems.append("SEAT_UNAVAILABLE")
        return {
            "issuable": not problems,
            "problems": problems,
            "material_present": material_present,
            "material_authorized": material_authorized,
            "teacher_signature_valid": teacher_ok,
            "seat_available": seat_available,
        }

    def issue_handoff_form(
        self,
        *,
        disk_root: str | Path,
        case_id: str,
        source: str,
        generation: str,
        signed_by: str,
        collection_mode: str,
        readable_blocks: List[str],
        page_ranges: Optional[List[str]],
        permissions: Optional[List[str]],
        handout_id: str,
        services: List[str],
        class_roster: List[str],
        teacher_signature_valid: bool,
        material_present: bool,
        seat_available: bool,
        seated_person_id: Optional[str] = None,
        issued_by: str = "class-coordinator",
        notes: str = "",
    ) -> Dict[str, Any]:
        """Issue a brand-new course from the entrance, if every gate passes.

        The gates are checked *before* the source intake is written, so a
        caller cannot swap material or revoke a signature after issuance and
        claim the class was issued under the changed state.
        """
        if self.intake_desk.ledger.latest("INTAKE") is not None:
            raise CourseError("this classroom already has a source; use a fresh course directory")
        if not material_present:
            return {"issued": False, "status": "ENTRANCE_REFUSED", "problems": ["MATERIAL_MISSING"], "source_intake_created": False}
        try:
            DiskImage(Path(disk_root))
        except Exception as exc:  # noqa: BLE001 - boundary
            return {"issued": False, "status": "ENTRANCE_REFUSED", "problems": [f"MATERIAL_UNREADABLE:{exc}"], "source_intake_created": False}
        if not teacher_signature_valid:
            return {"issued": False, "status": "ENTRANCE_REFUSED", "problems": ["TEACHER_SIGNATURE_INVALID"], "source_intake_created": False}
        if not seat_available:
            return {"issued": False, "status": "ENTRANCE_REFUSED", "problems": ["SEAT_UNAVAILABLE"], "source_intake_created": False}

        # A practice copy must actually let students see the authorized pages
        # and write in their private work layer, so default to the classroom
        # permissions when none are supplied.
        if permissions is None:
            permissions = [
                authz.VERIFY_PHYSICAL,
                authz.OBSERVE_RAW_BLOCK,
                authz.READ_RAW_CONTENT,
                authz.REPLAY_JOURNAL,
                authz.RUN_LEGACY_WRITEBACK_COW,
                authz.EXPORT_LOGICAL_RESULT,
                authz.WRITE_WORK_COPY,
            ]
        self.open_source(
            disk_root,
            case_id=case_id,
            source=source,
            generation=generation,
            signed_by=signed_by,
            collection_mode=collection_mode,
            readable_blocks=readable_blocks,
            page_ranges=page_ranges,
            permissions=permissions,
            notes=notes,
        )
        handout = self.issue_handout(
            handout_id=handout_id,
            services=services,
            class_roster=class_roster,
            issued_by=issued_by,
            teacher_signed=True,
        )
        first = _norm(seated_person_id or class_roster[0])
        self._require_participant(first, role=STUDENT)
        version = handout["record"]["payload"]["issued_versions"][collection_mode]
        self.record_receipt(
            handout_id=handout_id,
            person_id=first,
            service=collection_mode,
            returned_digest=version["digest"],
            signature="收件回条",
        )
        self.enter_course(person_id=first, handout_id=handout_id, service=collection_mode)
        return {
            "issued": True,
            "status": "COURSE_ISSUED",
            "source_intake_record": self._intake()["id"],
            "handout_record": handout["record"]["id"],
            "first_seated_person": first,
            "seat_available": seat_available,
        }

    def verify_applicant_progress(self, *, person_id: str, handout_id: str) -> Dict[str, Any]:
        """The applicant's segment of progress must be queryable after issuance."""
        person_id = _norm(person_id)
        handout = self._handout(handout_id)
        task_enter = self._task_enter_record(person_id, handout_id)
        if task_enter is None:
            return {"queryable": False, "reason": "applicant has no active task"}
        version = handout["payload"]["issued_versions"][task_enter["payload"]["service"]]
        audit = self.audit_person(person_id, handout_id)
        return {
            "queryable": True,
            "task_id": task_enter["payload"]["task_id"],
            "handoff_id": self._intake()["id"],
            "issued_version_digest": version["digest"],
            "continuation_status": audit["continuation_status"],
            "cells": audit["cells"],
        }

    def reattempt_issue_from_entrance(
        self,
        *,
        handout_id: Optional[str],
        new_handout_id: str,
        services: List[str],
        class_roster: List[str],
        material_present: bool,
        teacher_signature_valid: bool,
        seat_available: bool,
        issued_by: str = "class-coordinator",
    ) -> Dict[str, Any]:
        """Re-run issuance for the same example under current material/signature state.

        Material swapped for an unauthorized work layer, or a revoked teacher
        signature, each independently block actual issuance.
        """
        gates = self.entrance_gates(
            handout_id=handout_id,
            material_present=material_present,
            teacher_signature_valid=teacher_signature_valid,
            seat_available=seat_available,
        )
        if not gates["issuable"]:
            return {"issued": False, "status": "ENTRANCE_REFUSED", "problems": gates["problems"], "gates": gates}
        handout = self.issue_handout(
            handout_id=new_handout_id,
            services=services,
            class_roster=class_roster,
            issued_by=issued_by,
            teacher_signed=True,
        )
        return {"issued": bool(handout.get("issued")), "status": "COURSE_ISSUED", "record": handout.get("record"), "gates": gates}

    # ------------------------------------------------------------------
    # Class-only proof disclosure
    # ------------------------------------------------------------------
    def release_proof(self, *, proof: Dict[str, Any], to_person: str) -> Dict[str, Any]:
        """Proofs are disclosed only to the class processor ("本班处理人")."""
        if _norm(to_person) != self.course_processor:
            return {
                "released": False,
                "status": "PROOF_ONLY_TO_CLASS_PROCESSOR",
                "required_recipient": self.course_processor,
            }
        return {"released": True, "recipient": self.course_processor, "proof": proof}

    # ------------------------------------------------------------------
    # Independently checkable course receipt
    # ------------------------------------------------------------------
    _RECEIPT_KEYS = (
        "course_id",
        "handout_id",
        "service",
        "issued_version_digest",
        "recipient_digest",
        "receipt_status",
        "seat_won",
        "submission_status",
        "record_refs",
        "ledger_head",
    )

    def _receipt_digest(self, body: Dict[str, Any]) -> str:
        scoped = {k: body.get(k) for k in self._RECEIPT_KEYS}
        return sha256_text(json.dumps(scoped, ensure_ascii=False, sort_keys=True))

    def issue_course_receipt(self, *, person_id: str, handout_id: str) -> Dict[str, Any]:
        """Emit a self-verifying course receipt an independent party can check."""
        person_id = _norm(person_id)
        handout = self._handout(handout_id)
        receipt = self._receipt(handout_id, person_id)
        service = receipt["payload"]["service"] if receipt else authz.COW_MODE
        version = handout["payload"]["issued_versions"].get(service)
        task_enter = self._task_enter_record(person_id, handout_id)
        submission = self._submission(task_enter["payload"]["task_id"]) if task_enter else None
        holder = self.seat_holder()

        refs = [handout["id"]]
        if receipt:
            refs.append(receipt["id"])
        if task_enter:
            refs.append(task_enter["id"])
        if submission:
            refs.append(submission["id"])

        body = {
            "course_id": self.course_id,
            "handout_id": handout["payload"]["handout_id"],
            "service": service,
            "issued_version_digest": version["digest"] if version else None,
            "recipient_digest": receipt["payload"]["digest"] if receipt else None,
            "receipt_status": (
                "RECEIVED"
                if receipt and version and receipt["payload"]["digest"] == version["digest"]
                else "MISSING"
            ),
            "seat_won": bool(holder and holder["payload"]["person_id"] == person_id),
            "submission_status": submission["payload"]["status"] if submission else None,
            "record_refs": refs,
            "ledger_head": self.ledger.records()[-1]["hash"],
        }
        store = self._append(
            "COURSE_RECEIPT",
            {**{k: body[k] for k in self._RECEIPT_KEYS}, "receipt_digest": self._receipt_digest(body)},
            actor=person_id,
        )
        body["receipt_record_id"] = store["id"]
        body["receipt_digest"] = self._receipt_digest(body)
        return body

    def verify_course_receipt(self, receipt: Dict[str, Any]) -> Dict[str, Any]:
        """Independent check: recompute the digest and resolve every reference."""
        body = {k: receipt.get(k) for k in (*self._RECEIPT_KEYS,)}
        claimed = receipt.get("receipt_digest")
        problems = []
        if claimed is not None and claimed != self._receipt_digest(body):
            problems.append("receipt digest mismatch")
        for ref in receipt.get("record_refs", []) or []:
            if self.ledger.get(ref) is None:
                problems.append(f"missing ledger reference {ref}")
        if body.get("issued_version_digest") and body.get("recipient_digest"):
            if body["issued_version_digest"] != body["recipient_digest"]:
                problems.append("recipient receipt differs from issued version")
        chain = self.ledger.verify_chain()
        return {
            "ok": not problems and chain["ok"],
            "problems": problems,
            "receipt_digest": claimed,
            "recomputed_digest": self._receipt_digest(body),
            "ledger_chain_ok": chain["ok"],
        }

"""Command line for the intake and review desks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .fixtures import write_all_fixtures
from .intake import IntakeDesk
from .review import ReviewDesk
from .station import verify_station_bundle


def print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _split_csv(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="forensic-desk", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-fixtures", help="write fictional disks").add_argument("--out", default="disks")

    p = sub.add_parser("intake", help="receive a disk and create the single handoff record")
    p.add_argument("--case-dir", required=True)
    p.add_argument("--disk", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--generation", required=True)
    p.add_argument("--signed-by", required=True)
    p.add_argument("--mode", choices=["write_protected_station", "custodian_cow"], required=True)
    p.add_argument("--investigator", default="*")
    p.add_argument("--blocks", help="comma-separated IDs, including DIRECTORY/JOURNAL/LAYOUT")
    p.add_argument("--all-blocks", action="store_true")
    p.add_argument("--pages", help="comma-separated page tokens/ranges")
    p.add_argument("--permission", action="append", default=[])
    p.add_argument("--note", default="")

    p = sub.add_parser("amend", help="append a narrow authorization amendment")
    p.add_argument("--case-dir", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--by", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--pages", help="replacement page scope")
    p.add_argument("--add-permission", action="append", default=[])
    p.add_argument("--block", action="append", default=[])

    def review_cmd(name: str, help_text: str) -> argparse.ArgumentParser:
        rp = sub.add_parser(name, help=help_text)
        rp.add_argument("--case-dir", required=True)
        rp.add_argument("--as", dest="investigator", required=True)
        return rp

    rp = review_cmd("raw-block", "request a raw block observation")
    rp.add_argument("block_id")

    rp = review_cmd("page", "request one page under current page scope")
    rp.add_argument("page_id")

    rp = review_cmd("entry", "request physical/replayed/work entry provenance")
    rp.add_argument("--name")
    rp.add_argument("--entry-id")

    rp = review_cmd("absence", "request a scoped absence conclusion")
    rp.add_argument("name")

    rp = review_cmd("replay", "replay original journal without writing")

    rp = review_cmd("open-legacy", "run old viewer in COW or test station direct open")
    rp.add_argument("--target", choices=["cow", "write_protected_station"], default="cow")

    rp = review_cmd("rename", "investigator rename in private COW")
    rp.add_argument("entry_id")
    rp.add_argument("new_name")

    rp = review_cmd("write-line", "investigator write in private COW")
    rp.add_argument("entry_id")
    rp.add_argument("name")
    rp.add_argument("--block-id", default="WORK")
    rp.add_argument("--pages", default="")

    rp = review_cmd("confirm-write", "append investigator-first-write provenance")
    rp.add_argument("entry_id")

    rp = review_cmd("provenance", "review provenance graph for a record/URN")
    rp.add_argument("reference")

    rp = sub.add_parser("record", help="fetch one immutable ledger record")
    rp.add_argument("--case-dir", required=True)
    rp.add_argument("record_id")

    rp = sub.add_parser("verify-ledger", help="verify hash chain")
    rp.add_argument("--case-dir", required=True)

    rp = sub.add_parser("verify-station", help="third-party verify exported station directory")
    rp.add_argument("bundle_dir")

    sp = sub.add_parser("serve", help="run optional local JSON HTTP API")
    sp.add_argument("--cases-root", default="runs/http-cases")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8765)

    # Course desk (班务台) --------------------------------------------------
    cp = sub.add_parser("course", help="classroom / seat scheduling desk")
    csub = cp.add_subparsers(dest="course_command", required=True)

    def course_cmd(name: str, help_text: str, *, processor: bool = False) -> argparse.ArgumentParser:
        p = csub.add_parser(name, help=help_text)
        p.add_argument("--course-dir", required=True)
        if processor:
            p.add_argument("--processor", default="class-coordinator")
        return p

    p = course_cmd("open-source", "receive the source volume for a class", processor=True)
    p.add_argument("--disk", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--generation", required=True)
    p.add_argument("--signed-by", required=True)
    p.add_argument("--mode", choices=["write_protected_station", "custodian_cow"], required=True)
    p.add_argument("--blocks", required=True)
    p.add_argument("--pages")
    p.add_argument("--permission", action="append", default=[])

    p = course_cmd("register", "register a participant", processor=True)
    p.add_argument("person_id")
    p.add_argument("--role", choices=["student", "makeup"], default="student")

    p = course_cmd("issue-handout", "issue a scope-limited practice copy", processor=True)
    p.add_argument("handout_id")
    p.add_argument("--services", required=True, help="comma list of collection services")
    p.add_argument("--roster", required=True)
    p.add_argument("--issued-by", default="teacher")
    p.add_argument("--no-teacher-signature", action="store_true")

    p = course_cmd("receipt", "record a recipient receipt", processor=True)
    p.add_argument("handout_id")
    p.add_argument("person_id")
    p.add_argument("--service", choices=["custodian_cow", "write_protected_station"], required=True)
    p.add_argument("--digest", required=True)

    p = course_cmd("enter", "activate a task in the course", processor=True)
    p.add_argument("handout_id")
    p.add_argument("person_id")
    p.add_argument("--service", choices=["custodian_cow", "write_protected_station"], default="custodian_cow")

    p = course_cmd("require", "declare a cell's page dependency", processor=True)
    p.add_argument("task_id")
    p.add_argument("cell", type=int)
    p.add_argument("--page")
    p.add_argument("--independent-source", action="store_true")

    p = course_cmd("submit-process", "submit a cell's verifiable process", processor=True)
    p.add_argument("task_id")
    p.add_argument("cell", type=int)
    p.add_argument("--page")
    p.add_argument("--content", required=True)

    p = course_cmd("audit", "inspect how far a task may continue", processor=True)
    p.add_argument("person_id")
    p.add_argument("handout_id")

    p = course_cmd("withdraw-page", "withdraw a page's authority", processor=True)
    p.add_argument("page_id")
    p.add_argument("--scope", choices=["global", "task"], default="global")
    p.add_argument("--task-id")
    p.add_argument("--by", default="instructor")

    p = course_cmd("reauthorize-page", "license a corrected page", processor=True)
    p.add_argument("page_id")
    p.add_argument("--version-id", required=True)
    p.add_argument("--scope", choices=["global", "task"], default="task")
    p.add_argument("--task-id")
    p.add_argument("--by", default="instructor")

    p = course_cmd("seat-request", "queue for the single practice seat", processor=True)
    p.add_argument("person_id")
    p.add_argument("--handout-id")
    p.add_argument("--cell", type=int, required=True)

    p = course_cmd("seat-assign", "assign the seat by evidence order", processor=True)
    p.add_argument("--cell", type=int, required=True)

    p = course_cmd("seat-release", "release the seat", processor=True)

    p = course_cmd("seat-holder", "who actually holds the seat", processor=True)

    p = course_cmd("submit-progress", "hand progress to the academic office", processor=True)
    p.add_argument("task_id")
    p.add_argument("--as-student")

    p = course_cmd("office", "what the academic office actually holds", processor=True)

    p = course_cmd("reissue", "issue a fresh task after a page correction", processor=True)
    p.add_argument("new_handout_id")
    p.add_argument("source_handout_id")
    p.add_argument("--people", required=True)

    p = course_cmd("process-actual", "handle admission / arrears for a person", processor=True)
    p.add_argument("person_id")
    p.add_argument("handout_id")
    p.add_argument("--cell", type=int, required=True)
    p.add_argument("--seat-available", action="store_true")
    p.add_argument("--by", default="class-coordinator")

    p = course_cmd("minimal-continue", "confirm the smallest continuation", processor=True)
    p.add_argument("task_id")
    p.add_argument("--cells", required=True, help="comma list of cell numbers")

    p = course_cmd("freeze", "freeze a cohort environment", processor=True)
    p.add_argument("freeze_id")
    p.add_argument("--handout-id", required=True)
    p.add_argument("--service", choices=["custodian_cow", "write_protected_station"], required=True)
    p.add_argument("--members", required=True)
    p.add_argument("--by", default="instructor")

    p = course_cmd("freeze-status", "state of a cohort freeze", processor=True)
    p.add_argument("freeze_id")

    p = course_cmd("freeze-void", "void a freeze for a missing permission", processor=True)
    p.add_argument("freeze_id")
    p.add_argument("--page-id", required=True)
    p.add_argument("--service", choices=["custodian_cow", "write_protected_station"], required=True)
    p.add_argument("--missing-permission", required=True)
    p.add_argument("--by", default="instructor")

    p = course_cmd("freeze-regrant", "re-grant the whole frozen environment", processor=True)
    p.add_argument("freeze_id")
    p.add_argument("--page-id", required=True)
    p.add_argument("--permission", action="append", default=[])
    p.add_argument("--by", default="intake-desk")

    p = course_cmd("set-material", "mark the material as authorized/unauthorized", processor=True)
    p.add_argument("--authorized", action="store_true")
    p.add_argument("--description", default="")
    p.add_argument("--by", default="intake-desk")

    p = course_cmd("restore-material", "restore material to the seized volume", processor=True)

    p = course_cmd("revoke-signature", "revoke a handout's teacher signature", processor=True)
    p.add_argument("handout_id")
    p.add_argument("--by", default="principal")

    p = course_cmd("handoff-form", "issue a new class from the entrance", processor=True)
    p.add_argument("--disk", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--generation", required=True)
    p.add_argument("--signed-by", required=True)
    p.add_argument("--mode", choices=["custodian_cow", "write_protected_station"], required=True)
    p.add_argument("--blocks", required=True)
    p.add_argument("--pages")
    p.add_argument("--handout-id", required=True)
    p.add_argument("--services", required=True)
    p.add_argument("--roster", required=True)
    p.add_argument("--seated-person")
    p.add_argument("--material", choices=["present", "missing"], default="present")
    p.add_argument("--teacher-signature", choices=["valid", "invalid"], default="valid")
    p.add_argument("--seat", choices=["open", "closed"], default="open")

    p = course_cmd("profile", "query the applicant's queryable progress", processor=True)
    p.add_argument("person_id")
    p.add_argument("handout_id")

    p = course_cmd("receipt-issue", "emit an independently checkable course receipt", processor=True)
    p.add_argument("person_id")
    p.add_argument("handout_id")

    p = course_cmd("receipt-verify", "verify a course receipt JSON", processor=True)
    p.add_argument("receipt_json")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "init-fixtures":
        paths = write_all_fixtures(args.out)
        print_json({k: str(v) for k, v in paths.items()})
        return 0

    if args.command == "serve":
        from .server import serve

        serve(args.cases_root, host=args.host, port=args.port)
        return 0

    if args.command == "intake":
        desk = IntakeDesk(args.case_dir)
        result = desk.receive(
            args.disk,
            case_id=args.case_id,
            source=args.source,
            generation=args.generation,
            signed_by=args.signed_by,
            collection_mode=args.mode,
            investigator_id=args.investigator,
            readable_blocks=_split_csv(args.blocks),
            all_blocks=args.all_blocks,
            page_ranges=_split_csv(args.pages),
            permissions=args.permission or None,
            notes=args.note,
        )
        print_json(result)
        return 0

    if args.command == "amend":
        desk = IntakeDesk(args.case_dir)
        record = desk.amend_authorization(
            target_investigator=args.target,
            authorized_by=args.by,
            reason=args.reason,
            replace_page_ranges=_split_csv(args.pages),
            add_permissions=args.add_permission,
            readable_blocks_add=args.block,
        )
        print_json(record)
        return 0

    if args.command == "record":
        print_json(LedgerRecordShim(args.case_dir).get(args.record_id))
        return 0

    if args.command == "verify-ledger":
        from .ledger import Ledger

        print_json(Ledger(args.case_dir).verify_chain())
        return 0

    if args.command == "verify-station":
        print_json(verify_station_bundle(args.bundle_dir))
        return 0

    if args.command == "course":
        return _run_course(args)

    # Commands requiring a review desk.
    desk = ReviewDesk(args.case_dir, args.investigator)
    if args.command == "raw-block":
        response = desk.request_raw_block(args.block_id)
    elif args.command == "page":
        response = desk.request_page(args.page_id)
    elif args.command == "entry":
        response = desk.request_entry(name=args.name, entry_id=args.entry_id)
    elif args.command == "absence":
        response = desk.request_absence(args.name)
    elif args.command == "replay":
        response = desk.submit({"kind": "replay"})
    elif args.command == "open-legacy":
        response = desk.open_legacy(args.target)
    elif args.command == "rename":
        response = desk.rename_entry(args.entry_id, args.new_name)
    elif args.command == "write-line":
        pages = _split_csv(args.pages) or []
        response = desk.write_line(args.entry_id, args.name, pages=pages)
    elif args.command == "confirm-write":
        response = desk.confirm_investigator_first_write(args.entry_id)
    elif args.command == "provenance":
        print_json(desk.review_provenance(args.reference))
        return 0
    else:  # pragma: no cover - argparse enforces commands
        raise AssertionError(args.command)

    print_json(response)
    return 0


def _run_course(args) -> int:
    from .course import CourseDesk

    desk = CourseDesk(args.course_dir, class_processor=getattr(args, "processor", "class-coordinator"))
    cmd = args.course_command

    if cmd == "open-source":
        result = desk.open_source(
            args.disk,
            case_id=args.case_id,
            source=args.source,
            generation=args.generation,
            signed_by=args.signed_by,
            collection_mode=args.mode,
            readable_blocks=_split_csv(args.blocks) or [],
            page_ranges=_split_csv(args.pages),
            permissions=args.permission or None,
        )
    elif cmd == "register":
        result = desk.register_participant(args.person_id, role=args.role)
    elif cmd == "issue-handout":
        result = desk.issue_handout(
            handout_id=args.handout_id,
            services=_split_csv(args.services) or [],
            class_roster=_split_csv(args.roster) or [],
            issued_by=args.issued_by,
            teacher_signed=not args.no_teacher_signature,
        )
    elif cmd == "receipt":
        result = desk.record_receipt(
            handout_id=args.handout_id, person_id=args.person_id, service=args.service, returned_digest=args.digest
        )
    elif cmd == "enter":
        result = desk.enter_course(person_id=args.person_id, handout_id=args.handout_id, service=args.service)
    elif cmd == "require":
        result = desk.set_cell_requirement(
            task_id=args.task_id, cell=args.cell, page_id=args.page, independent_source=args.independent_source
        )
    elif cmd == "submit-process":
        # The task id is "<person>:<handout>", so the owner is its prefix.
        result = desk.submit_cell_process(
            task_id=args.task_id,
            cell=args.cell,
            page_id=args.page,
            content=args.content,
            submitted_by=args.task_id.split(":", 1)[0],
        )
    elif cmd == "audit":
        result = desk.audit_person(args.person_id, args.handout_id)
    elif cmd == "withdraw-page":
        result = desk.withdraw_page_reference(
            page_id=args.page_id, scope=args.scope, task_id=args.task_id, by=args.by
        )
    elif cmd == "reauthorize-page":
        result = desk.reauthorize_page_reference(
            page_id=args.page_id, version_id=args.version_id, scope=args.scope, task_id=args.task_id, by=args.by
        )
    elif cmd == "seat-request":
        result = desk.request_seat(person_id=args.person_id, handout_id=args.handout_id, cell=args.cell)
    elif cmd == "seat-assign":
        result = desk.assign_seat(cell=args.cell)
    elif cmd == "seat-release":
        result = desk.release_seat()
    elif cmd == "seat-holder":
        result = desk.who_got_the_seat()
    elif cmd == "submit-progress":
        result = desk.submit_progress(task_id=args.task_id, as_student=args.as_student)
    elif cmd == "office":
        result = desk.academic_office_view()
    elif cmd == "reissue":
        result = desk.reissue_handout(
            new_handout_id=args.new_handout_id,
            source_handout_id=args.source_handout_id,
            person_ids=_split_csv(args.people) or [],
            issued_by="teacher",
        )
    elif cmd == "process-actual":
        result = desk.process_actual(
            person_id=args.person_id,
            handout_id=args.handout_id,
            cell=args.cell,
            seat_available=args.seat_available,
            by=args.by,
        )
    elif cmd == "minimal-continue":
        result = desk.confirm_minimal_continuation(
            task_id=args.task_id, cells=[int(c) for c in (_split_csv(args.cells) or [])], by="class-coordinator"
        )
    elif cmd == "freeze":
        result = desk.freeze_cohort(
            freeze_id=args.freeze_id,
            handout_id=args.handout_id,
            service=args.service,
            members=_split_csv(args.members) or [],
            by=args.by,
        )
    elif cmd == "freeze-status":
        result = desk.freeze_status(args.freeze_id)
    elif cmd == "freeze-void":
        result = desk.freeze_missing_permission(
            freeze_id=args.freeze_id,
            page_id=args.page_id,
            service=args.service,
            missing_permission=args.missing_permission,
            by=args.by,
        )
    elif cmd == "freeze-regrant":
        result = desk.regrant_whole_environment(
            freeze_id=args.freeze_id, page_id=args.page_id, by=args.by, add_permissions=args.permission or []
        )
    elif cmd == "set-material":
        result = desk.set_material_state(authorized=args.authorized, description=args.description, by=args.by)
    elif cmd == "restore-material":
        result = desk.restore_material()
    elif cmd == "revoke-signature":
        result = desk.revoke_teacher_signature(handout_id=args.handout_id, by=args.by)
    elif cmd == "handoff-form":
        result = desk.issue_handoff_form(
            disk_root=args.disk,
            case_id=args.case_id,
            source=args.source,
            generation=args.generation,
            signed_by=args.signed_by,
            collection_mode=args.mode,
            readable_blocks=_split_csv(args.blocks) or [],
            page_ranges=_split_csv(args.pages),
            permissions=None,
            handout_id=args.handout_id,
            services=_split_csv(args.services) or [],
            class_roster=_split_csv(args.roster) or [],
            seated_person_id=args.seated_person,
            teacher_signature_valid=(args.teacher_signature == "valid"),
            material_present=(args.material == "present"),
            seat_available=(args.seat == "open"),
        )
    elif cmd == "profile":
        result = desk.verify_applicant_progress(person_id=args.person_id, handout_id=args.handout_id)
    elif cmd == "receipt-issue":
        result = desk.issue_course_receipt(person_id=args.person_id, handout_id=args.handout_id)
    elif cmd == "receipt-verify":
        result = desk.verify_course_receipt(json.loads(args.receipt_json))
    else:  # pragma: no cover
        raise AssertionError(cmd)

    print_json(result)
    return 0


class LedgerRecordShim:
    def __init__(self, case_dir: str):
        from .ledger import Ledger

        self.ledger = Ledger(case_dir)

    def get(self, record_id: str) -> Dict[str, Any]:
        return self.ledger.require(record_id)


if __name__ == "__main__":
    sys.exit(main())

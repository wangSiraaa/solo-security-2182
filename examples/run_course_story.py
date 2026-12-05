#!/usr/bin/env python3
"""End-to-end classroom (班务台) story from the prompt.

Run with:  python3 examples/run_course_story.py
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from forensic_desk import CourseDesk, make_tree_writable  # noqa: E402
from forensic_desk import authz  # noqa: E402
from forensic_desk.fixtures import write_all_fixtures  # noqa: E402


def line(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def show(label: str, value) -> None:
    print(f"{label}: {json.dumps(value, ensure_ascii=False)}")


def main() -> int:
    run_root = ROOT / "runs" / "course-story"
    if run_root.exists():
        make_tree_writable(run_root)
        shutil.rmtree(run_root)
    disks = write_all_fixtures(run_root / "disks")

    # ------------------------------------------------------------------
    line("1. 班务台接盘：签发一份有范围限制的练习副本")
    desk = CourseDesk(run_root / "class-a")
    desk.open_source(
        disks["case1401"],
        case_id="CLASS-A",
        source="虚构卷宗盘 SN-1401",
        generation="G1",
        signed_by="保全员甲/委托人乙",
        collection_mode=authz.COW_MODE,
        readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK100", "BLK200", "BLK300", "BLK900"],
        page_ranges=["P100", "P201", "P301", "P900"],
        permissions=[
            authz.READ_RAW_CONTENT,
            authz.WRITE_WORK_COPY,
            authz.EXPORT_LOGICAL_RESULT,
            authz.REPLAY_JOURNAL,
            authz.VERIFY_PHYSICAL,
            authz.RUN_LEGACY_WRITEBACK_COW,
        ],
    )
    for person in ("jia", "yi"):
        desk.register_participant(person, role="student")
    desk.register_participant("makeup01", role="makeup")

    handout = desk.issue_handout(
        handout_id="H1",
        services=[authz.COW_MODE, authz.STATION_MODE],
        class_roster=["jia", "yi"],
        issued_by="教师甲",
        teacher_signed=True,
    )
    version = handout["record"]["payload"]["issued_versions"][authz.COW_MODE]
    show("实际发出的版本摘要", version["digest"][:16])
    show("实际发出的页", version["issued_pages"])

    for person in ("jia", "yi"):
        desk.record_receipt(
            handout_id="H1", person_id=person, service=authz.COW_MODE, returned_digest=version["digest"]
        )
        desk.enter_course(person_id=person, handout_id="H1", service=authz.COW_MODE)

    # ------------------------------------------------------------------
    line("2. 甲乙第 1 格各交一段可核过程，第 2 格甲需复核页、乙用独立来源")
    for person in ("jia", "yi"):
        desk.set_cell_requirement(task_id=f"{person}:H1", cell=1, page_id="P100")
        desk.submit_cell_process(
            task_id=f"{person}:H1", cell=1, page_id="P100", content=f"{person}-cell1", submitted_by=person
        )
    desk.set_cell_requirement(task_id="jia:H1", cell=2, page_id="P201")
    desk.set_cell_requirement(task_id="yi:H1", cell=2, independent_source=True)
    show("甲续练审计", {
        "status": desk.audit_person("jia", "H1")["continuation_status"],
        "cells": [(c["cell"], c["continuation"]) for c in desk.audit_person("jia", "H1")["cells"]],
    })
    show("乙续练审计", {
        "status": desk.audit_person("yi", "H1")["continuation_status"],
        "cells": [(c["cell"], c["continuation"]) for c in desk.audit_person("yi", "H1")["cells"]],
    })

    # ------------------------------------------------------------------
    line("3. 甲所需页重新确认：只让甲的任务失去依据，乙不受影响")
    withdrawal = desk.withdraw_page_reference(
        page_id="P201", scope="task", task_id="jia:H1", by="指导教师", reason="源页需重新确认"
    )
    show("受影响任务", withdrawal["impacted_tasks"])
    show("撤页后甲", desk.audit_person("jia", "H1")["continuation_status"])
    show("撤页后乙", desk.audit_person("yi", "H1")["continuation_status"])
    show("甲任务内 P201", desk.page_status("P201", authz.COW_MODE, task_id="jia:H1"))
    # A *global* withdrawal of a page must be refused by both collection services.
    desk.withdraw_page_reference(page_id="P900", scope="global", by="指导教师", reason="示例：全局撤页")
    show("全局撤页 P900 两种服务", desk.page_offered_by_any_service("P900"))

    reauth = desk.reauthorize_page_reference(
        page_id="P201", version_id="P201-CORR", scope="task", task_id="jia:H1", by="指导教师"
    )
    show("更正确认不改写原件", reauth["confirmation"]["payload"]["submitted_work_relabelled_as_original"])
    show("新版许可后甲", desk.audit_person("jia", "H1")["continuation_status"])

    # ------------------------------------------------------------------
    line("4. 第 3 格现场唯一实践席：证明齐全的在课续练优先，补课生仅此格")
    for person in ("jia", "yi"):
        desk.set_cell_requirement(task_id=f"{person}:H1", cell=3, page_id="P301")
    desk.request_seat(person_id="jia", handout_id="H1", cell=3)
    desk.request_seat(person_id="yi", handout_id="H1", cell=3)
    desk.request_seat(person_id="makeup01", handout_id=None, cell=3)
    seat1 = desk.assign_seat(cell=3)
    desk.release_seat()
    seat2 = desk.assign_seat(cell=3)
    desk.release_seat()
    seat3 = desk.assign_seat(cell=3)
    show("席位顺序", [seat1["person_id"], seat2["person_id"], seat3["person_id"]])
    show("席位最终实际给了谁", desk.who_got_the_seat()["history"])

    # ------------------------------------------------------------------
    line("5. 第 4 格实践席已关闭，三人均可改约；已交进度按实际处理")
    desk.set_cell_requirement(task_id="jia:H1", cell=4, page_id="P301")
    desk.set_cell_requirement(task_id="yi:H1", cell=4, page_id="P301")
    for person, handout in (("jia", "H1"), ("yi", "H1"), ("makeup01", "H1")):
        show(
            f"{person} 第4格",
            {
                k: desk.process_actual(person_id=person, handout_id=handout, cell=4, seat_available=False)[k]
                for k in ("admission", "can_reschedule", "continuation_status")
            },
        )

    # ------------------------------------------------------------------
    line("6. 已交教务处的练习：不能只改目录就当另一个学生的最新成果")
    for person in ("jia", "yi"):
        desk.submit_cell_process(
            task_id=f"{person}:H1", cell=3, page_id="P301", content=f"{person}-cell3", submitted_by=person
        )
    desk.submit_progress(task_id="jia:H1")
    show("甲已交教务处", desk.academic_office_view()["held"])
    show("试图把甲成果当乙最新成果", desk.submit_progress(task_id="jia:H1", as_student="yi")["status"])
    show("重领后原交件仍保留", len(desk.academic_office_view()["held"]))

    # ------------------------------------------------------------------
    line("7. 课程回执：第三方可独立复核；证明只发本班处理人")
    receipt = desk.issue_course_receipt(person_id="jia", handout_id="H1")
    show("回执状态", receipt["receipt_status"])
    show("回执独立核验", desk.verify_course_receipt(receipt)["ok"])
    processor_desk = CourseDesk(run_root / "class-a", class_processor="processor")
    show("发给学员", processor_desk.release_proof(proof=receipt, to_person="jia")["status"])
    show("发给本班处理人", processor_desk.release_proof(proof=receipt, to_person="processor")["released"])

    # ------------------------------------------------------------------
    line("8. 换新卷发借课单：材料、教师签发、席位齐全时，从入口真的发课")
    new_desk = CourseDesk(run_root / "new-class")
    new_desk.register_participant("applicant", role="student")
    issued = new_desk.issue_handoff_form(
        disk_root=disks["second"],
        case_id="NEW-CASE",
        source="新收卷 SN-2",
        generation="G3",
        signed_by="委托人丙",
        collection_mode=authz.COW_MODE,
        readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK001"],
        page_ranges=["P001", "P002"],
        permissions=[authz.READ_RAW_CONTENT, authz.WRITE_WORK_COPY],
        handout_id="HN",
        services=[authz.COW_MODE],
        class_roster=["applicant"],
        teacher_signature_valid=True,
        material_present=True,
        seat_available=True,
    )
    show("发课结果", {"issued": issued["issued"], "status": issued["status"]})
    new_desk.set_cell_requirement(task_id="applicant:HN", cell=1, page_id="P001")
    new_desk.submit_cell_process(
        task_id="applicant:HN", cell=1, page_id="P001", content="queryable", submitted_by="applicant"
    )
    progress = new_desk.verify_applicant_progress(person_id="applicant", handout_id="HN")
    show("申请人可查询进度", {"queryable": progress["queryable"], "status": progress["continuation_status"]})

    # ------------------------------------------------------------------
    line("9. 重办同一个例：仅改成未经许可的工作层；再还原材料、仅撤签发权")
    desk_reattempt = new_desk
    desk_reattempt.set_material_state(authorized=False, description="未经许可的工作层")
    blocked_material = desk_reattempt.reattempt_issue_from_entrance(
        handout_id="HN", new_handout_id="HN-MATERIAL", services=[authz.COW_MODE],
        class_roster=["applicant"], material_present=True, teacher_signature_valid=True, seat_available=True,
    )
    show("未经许可工作层", {"issued": blocked_material["issued"], "problems": blocked_material["problems"]})

    desk_reattempt.restore_material()
    desk_reattempt.revoke_teacher_signature(handout_id="HN", by="校长", reason="签发权撤回")
    blocked_signature = desk_reattempt.reattempt_issue_from_entrance(
        handout_id="HN", new_handout_id="HN-SIGNED", services=[authz.COW_MODE],
        class_roster=["applicant"], material_present=True, teacher_signature_valid=True, seat_available=True,
    )
    show("仅撤签发权", {"issued": blocked_signature["issued"], "problems": blocked_signature["problems"]})

    line("完成")
    print("所有产物位于", run_root)
    print("可运行：python3 -m unittest discover -s tests -v")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

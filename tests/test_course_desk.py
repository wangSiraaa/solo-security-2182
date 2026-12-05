from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from forensic_desk import CourseDesk, ReviewDesk, make_tree_writable
from forensic_desk import authz as authz
from forensic_desk.fixtures import write_all_fixtures


class CourseDeskTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="course-test-"))
        self.disks = write_all_fixtures(self.tmp / "disks")

    def tearDown(self) -> None:
        make_tree_writable(self.tmp)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # Fixtures / helpers
    # ------------------------------------------------------------------
    def build_class(
        self,
        name: str = "class-a",
        *,
        roster=("jia", "yi"),
        roles=None,
        services=(authz.COW_MODE,),
        mode=authz.COW_MODE,
        pages=("P100", "P201", "P301", "P900"),
    ) -> CourseDesk:
        desk = CourseDesk(self.tmp / name)
        desk.open_source(
            self.disks["case1401"],
            case_id=f"CASE-{name}",
            source="虚构卷宗盘 SN-1401",
            generation="G1",
            signed_by="保全员甲/委托人乙",
            collection_mode=mode,
            readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK100", "BLK200", "BLK300", "BLK900"],
            page_ranges=list(pages),
            permissions=[
                authz.READ_RAW_CONTENT,
                authz.WRITE_WORK_COPY,
                authz.EXPORT_LOGICAL_RESULT,
                authz.REPLAY_JOURNAL,
                authz.RUN_LEGACY_WRITEBACK_COW,
                authz.VERIFY_PHYSICAL,
            ],
        )
        roles = roles or {}
        for person in roster:
            desk.register_participant(person, role=roles.get(person, "student"))
        handout = desk.issue_handout(
            handout_id="H1",
            services=list(services),
            class_roster=list(roster),
            issued_by="教师甲",
            teacher_signed=True,
        )
        version = handout["record"]["payload"]["issued_versions"][services[0]]
        for person in roster:
            if roles.get(person) == "makeup":
                continue
            desk.record_receipt(
                handout_id="H1",
                person_id=person,
                service=services[0],
                returned_digest=version["digest"],
                signature="回条",
            )
            desk.enter_course(person_id=person, handout_id="H1", service=services[0])
        return desk

    def _issued_digest(self, desk: CourseDesk, handout_id: str, service: str = authz.COW_MODE) -> str:
        return desk._handout(handout_id)["payload"]["issued_versions"][service]["digest"]

    # ------------------------------------------------------------------
    # Core continuation audit
    # ------------------------------------------------------------------
    def test_audit_uses_intake_derivable_issued_and_receipt(self) -> None:
        desk = self.build_class()
        # Cell 1 (both submitted a verifiable process), cell 2 differs.
        for person in ("jia", "yi"):
            desk.set_cell_requirement(task_id=f"{person}:H1", cell=1, page_id="P100")
        desk.set_cell_requirement(task_id="jia:H1", cell=2, page_id="P201")
        desk.set_cell_requirement(task_id="yi:H1", cell=2, independent_source=True)
        for person in ("jia", "yi"):
            desk.submit_cell_process(
                task_id=f"{person}:H1", cell=1, page_id="P100", content=f"{person}-cell1", submitted_by=person
            )

        jia = desk.audit_person("jia", "H1")
        self.assertEqual(jia["receipt_status"], "RECEIVED")
        self.assertIn("P201", jia["issued_pages"])
        self.assertEqual(jia["continuation_status"], "CAN_PROCEED_ALL")

        # A page correction invalidates only the task that cites it.
        withdrawal = desk.withdraw_page_reference(
            page_id="P201", scope="task", task_id="jia:H1", by="指导教师", reason="源页需重新确认"
        )
        self.assertEqual(withdrawal["impacted_tasks"], ["jia:H1"])
        jia = desk.audit_person("jia", "H1")
        self.assertEqual(jia["continuation_status"], "BLOCKED_AT_CELL")
        self.assertEqual(jia["first_blocked_cell"], 2)
        yi = desk.audit_person("yi", "H1")
        self.assertEqual(yi["continuation_status"], "CAN_PROCEED_ALL")

        # The new license is complete; the task may resume without redoing cell 1.
        reauth = desk.reauthorize_page_reference(
            page_id="P201", version_id="VER-P201-CORR", scope="task", task_id="jia:H1", by="指导教师"
        )
        self.assertFalse(reauth["confirmation"]["payload"]["submitted_work_relabelled_as_original"])
        jia = desk.audit_person("jia", "H1")
        self.assertEqual(jia["continuation_status"], "CAN_PROCEED_ALL")
        self.assertEqual(jia["cells"][0]["continuation"], "PASSED")

    def test_shared_draft_is_not_per_student_proof(self) -> None:
        desk = self.build_class()
        for person in ("jia", "yi"):
            desk.set_cell_requirement(task_id=f"{person}:H1", cell=1, page_id="P100")
        # Identical draft text copied between students.
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="同一段草稿", submitted_by="jia")
        desk.submit_cell_process(task_id="yi:H1", cell=1, page_id="P100", content="同一段草稿", submitted_by="yi")

        shared = desk.shared_draft_owners(task_id="jia:H1", cell=1)
        self.assertEqual(shared, ["yi"])
        submission = desk.submit_progress(task_id="jia:H1")
        self.assertFalse(submission["submitted"])
        self.assertEqual(submission["status"], "SHARED_DRAFT_NOT_PER_STUDENT_PROOF")

    # ------------------------------------------------------------------
    # Submitted work at the academic office
    # ------------------------------------------------------------------
    def test_submitted_exercise_cannot_be_relabelled(self) -> None:
        desk = self.build_class(roster=("jia", "yi"))
        desk.set_cell_requirement(task_id="jia:H1", cell=1, page_id="P100")
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="jia-1", submitted_by="jia")
        submitted = desk.submit_progress(task_id="jia:H1")
        self.assertTrue(submitted["submitted"])

        # Ask the desk to treat the already-stored exercise as yi's latest result.
        relabel = desk.submit_progress(task_id="jia:H1", as_student="yi")
        self.assertFalse(relabel["submitted"])
        self.assertEqual(relabel["status"], "CANNOT_RELABEL_AS_ANOTHER_STUDENT")

        office = desk.academic_office_view()["held"]
        self.assertEqual(len(office), 1)
        self.assertEqual(office[0]["person_id"], "jia")

    def test_reissue_is_a_new_task_not_a_rename(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.set_cell_requirement(task_id="jia:H1", cell=1, page_id="P100")
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="jia-1", submitted_by="jia")
        first = desk.submit_progress(task_id="jia:H1")
        self.assertTrue(first["submitted"])

        # A global withdrawal removes P201 from the class and from fresh versions.
        desk.withdraw_page_reference(page_id="P201", scope="global", by="指导教师")
        reissue = desk.reissue_handout(
            new_handout_id="H2", source_handout_id="H1", person_ids=["jia"], issued_by="教师甲", teacher_signed=True
        )
        self.assertTrue(reissue["issued"])
        self.assertFalse(reissue["record"]["payload"]["relabel_of_submitted"])
        new_version = reissue["record"]["payload"]["issued_versions"][authz.COW_MODE]
        self.assertNotIn("P201", new_version["issued_pages"])

        # The original submitted work stays at the office, unaltered.
        office = desk.academic_office_view()["held"]
        self.assertEqual(len(office), 1)
        self.assertEqual(office[0]["submission_record"], first["submission_record"])

    # ------------------------------------------------------------------
    # Both collection services stop offering a revoked page
    # ------------------------------------------------------------------
    def test_revoked_page_is_refused_by_both_services(self) -> None:
        desk = self.build_class(services=(authz.COW_MODE, authz.STATION_MODE))
        desk.withdraw_page_reference(page_id="P201", scope="global", by="指导教师")
        status = desk.page_offered_by_any_service("P201")
        self.assertEqual(status[authz.COW_MODE], "REVOKED")
        self.assertEqual(status[authz.STATION_MODE], "REVOKED")

        # A freshly-issued version must not resurrect the withdrawn page.
        handout = desk.issue_handout(
            handout_id="H2",
            services=[authz.COW_MODE, authz.STATION_MODE],
            class_roster=["jia", "yi"],
            issued_by="教师甲",
        )
        for service in (authz.COW_MODE, authz.STATION_MODE):
            self.assertNotIn("P201", handout["record"]["payload"]["issued_versions"][service]["issued_pages"])

    # ------------------------------------------------------------------
    # Seat: proof-complete in-class first, makeup last
    # ------------------------------------------------------------------
    def test_single_seat_goes_to_proof_complete_in_class_before_makeup(self) -> None:
        desk = self.build_class(roster=("jia", "yi", "makeup01"), roles={"makeup01": "makeup"})
        # The make-up student is deliberately not on the handout: they may only
        # use the seat at cell 3, after proof-complete in-class students.
        for person in ("jia", "yi"):
            desk.set_cell_requirement(task_id=f"{person}:H1", cell=1, page_id="P100")
            desk.submit_cell_process(
                task_id=f"{person}:H1", cell=1, page_id="P100", content=f"{person}-1", submitted_by=person
            )
        desk.request_seat(person_id="jia", handout_id="H1", cell=3)
        desk.request_seat(person_id="yi", handout_id="H1", cell=3)
        desk.request_seat(person_id="makeup01", handout_id=None, cell=3)

        first = desk.assign_seat(cell=3)
        self.assertEqual(first["person_id"], "jia")
        desk.release_seat()
        second = desk.assign_seat(cell=3)
        self.assertEqual(second["person_id"], "yi")
        desk.release_seat()
        third = desk.assign_seat(cell=3)
        self.assertEqual(third["person_id"], "makeup01")
        self.assertEqual(third["role"], "makeup")

        history = desk.who_got_the_seat()["history"]
        self.assertEqual([h["person_id"] for h in history], ["jia", "yi", "makeup01"])

    def test_makeup_may_only_hold_seat_at_designated_cell(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.register_participant("makeup01", role="makeup")
        desk.request_seat(person_id="makeup01", handout_id=None, cell=3)
        at_cell_2 = desk.assign_seat(cell=2)
        self.assertFalse(at_cell_2["assigned"])
        at_cell_3 = desk.assign_seat(cell=3)
        self.assertEqual(at_cell_3["person_id"], "makeup01")

    # ------------------------------------------------------------------
    # Cohort freeze
    # ------------------------------------------------------------------
    def test_cohort_freeze_void_blocks_every_member_until_regrant(self) -> None:
        desk = self.build_class()
        desk.freeze_cohort(
            freeze_id="F1", handout_id="H1", service=authz.COW_MODE, members=["jia", "yi"], by="指导教师"
        )
        self.assertEqual(desk.freeze_status("F1")["state"], "ACTIVE")
        self.assertTrue(desk.can_continue_in_freeze(freeze_id="F1", person_id="jia")["may_continue"])

        desk.freeze_missing_permission(
            freeze_id="F1",
            page_id="P100",
            service=authz.COW_MODE,
            missing_permission=authz.READ_RAW_CONTENT,
            by="复核员",
        )
        for person in ("jia", "yi"):
            self.assertFalse(desk.can_continue_in_freeze(freeze_id="F1", person_id=person)["may_continue"])
        self.assertEqual(desk.freeze_status("F1")["state"], "VOIDED_AWAITING_WHOLE_ENVIRONMENT_REGRANT")

        desk.regrant_whole_environment(
            freeze_id="F1", page_id="P100", by="保全员", add_permissions=[authz.READ_RAW_CONTENT]
        )
        self.assertTrue(desk.can_continue_in_freeze(freeze_id="F1", person_id="jia")["may_continue"])

    # ------------------------------------------------------------------
    # Course receipt is independently checkable; proofs only to processor
    # ------------------------------------------------------------------
    def test_course_receipt_is_independently_checkable(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.set_cell_requirement(task_id="jia:H1", cell=1, page_id="P100")
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="jia-1", submitted_by="jia")
        desk.submit_progress(task_id="jia:H1")

        receipt = desk.issue_course_receipt(person_id="jia", handout_id="H1")
        verification = desk.verify_course_receipt(receipt)
        self.assertTrue(verification["ok"])
        self.assertEqual(receipt["receipt_status"], "RECEIVED")

        # Tampering flips the digest.
        tampered = dict(receipt)
        tampered["ledger_head"] = "0" * 64
        self.assertFalse(desk.verify_course_receipt(tampered)["ok"])

    def test_proofs_only_go_to_the_class_processor(self) -> None:
        desk = CourseDesk(self.tmp / "proof-class", class_processor="processor")
        proof = {"result": "secret"}
        denied = desk.release_proof(proof=proof, to_person="jia")
        self.assertFalse(denied["released"])
        self.assertEqual(denied["status"], "PROOF_ONLY_TO_CLASS_PROCESSOR")
        allowed = desk.release_proof(proof=proof, to_person="processor")
        self.assertTrue(allowed["released"])

    # ------------------------------------------------------------------
    # Full narrative scenario
    # ------------------------------------------------------------------
    def test_class_three_cell_seat_scenario(self) -> None:
        desk = self.build_class(roster=("jia", "yi"))
        desk.register_participant("makeup01", role="makeup")

        for person in ("jia", "yi"):
            desk.set_cell_requirement(task_id=f"{person}:H1", cell=1, page_id="P100")
            desk.submit_cell_process(
                task_id=f"{person}:H1", cell=1, page_id="P100", content=f"{person}-cell1", submitted_by=person
            )

        # Cell 2: jia needs P201 (re-confirmed); yi uses an independent source.
        desk.set_cell_requirement(task_id="jia:H1", cell=2, page_id="P201")
        desk.set_cell_requirement(task_id="yi:H1", cell=2, independent_source=True)

        audit_jia = desk.audit_person("jia", "H1")
        self.assertEqual(audit_jia["continuation_status"], "CAN_PROCEED_ALL")
        desk.withdraw_page_reference(page_id="P201", scope="task", task_id="jia:H1", by="指导教师")
        self.assertEqual(desk.audit_person("jia", "H1")["continuation_status"], "BLOCKED_AT_CELL")
        self.assertEqual(desk.audit_person("yi", "H1")["continuation_status"], "CAN_PROCEED_ALL")

        desk.reauthorize_page_reference(page_id="P201", version_id="CORR-1", scope="task", task_id="jia:H1", by="指导教师")
        desk.submit_cell_process(task_id="jia:H1", cell=2, page_id="P201", content="jia-cell2-resubmitted", submitted_by="jia")
        desk.submit_cell_process(task_id="yi:H1", cell=2, page_id=None, content="yi-independent-cell2", submitted_by="yi")
        self.assertEqual(desk.audit_person("jia", "H1")["continuation_status"], "CAN_PROCEED_ALL")
        self.assertEqual(desk.audit_person("yi", "H1")["continuation_status"], "CAN_PROCEED_ALL")

        # Cell 3: single seat, proof-complete in-class students first, makeup last.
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
        self.assertEqual([seat1["person_id"], seat2["person_id"], seat3["person_id"]], ["jia", "yi", "makeup01"])

        # Cell 4: jia's new-version license is complete, but the seat is closed.
        desk.set_cell_requirement(task_id="jia:H1", cell=4, page_id="P301")
        for person, handout in (("jia", "H1"), ("yi", "H1"), ("makeup01", "H1")):
            result = desk.process_actual(person_id=person, handout_id=handout, cell=4, seat_available=False)
            self.assertFalse(result["admission"]["admitted"])
            self.assertTrue(result["can_reschedule"])

        final = desk.who_got_the_seat()
        self.assertEqual([h["person_id"] for h in final["history"]], ["jia", "yi", "makeup01"])

    # ------------------------------------------------------------------
    # New-case borrowing form and the two blocking changes
    # ------------------------------------------------------------------
    def _new_case_desk(self, name: str) -> CourseDesk:
        desk = CourseDesk(self.tmp / name)
        desk.register_participant("applicant", role="student")
        return desk

    def test_handoff_form_issues_and_progress_is_queryable(self) -> None:
        desk = self._new_case_desk("new-case")
        result = desk.issue_handoff_form(
            disk_root=self.disks["second"],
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
        self.assertTrue(result["issued"])
        self.assertEqual(result["status"], "COURSE_ISSUED")

        desk.set_cell_requirement(task_id="applicant:HN", cell=1, page_id="P001")
        progress = desk.verify_applicant_progress(person_id="applicant", handout_id="HN")
        self.assertTrue(progress["queryable"])
        submitted = desk.submit_cell_process(
            task_id="applicant:HN", cell=1, page_id="P001", content="queryable-segment", submitted_by="applicant"
        )
        self.assertTrue(submitted["accepted"])
        progress = desk.verify_applicant_progress(person_id="applicant", handout_id="HN")
        self.assertTrue(progress["queryable"])
        self.assertEqual(progress["continuation_status"], "CAN_PROCEED_ALL")

    def test_entrance_gates_refuse_before_writing_intake(self) -> None:
        desk = self._new_case_desk("entrance")
        result = desk.issue_handoff_form(
            disk_root=self.disks["second"],
            case_id="N",
            source="s",
            generation="g",
            signed_by="t",
            collection_mode=authz.COW_MODE,
            readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK001"],
            page_ranges=["P001"],
            permissions=[authz.READ_RAW_CONTENT],
            handout_id="HN",
            services=[authz.COW_MODE],
            class_roster=["applicant"],
            teacher_signature_valid=True,
            material_present=True,
            seat_available=False,
        )
        self.assertFalse(result["issued"])
        self.assertIn("SEAT_UNAVAILABLE", result["problems"])
        self.assertFalse(result["source_intake_created"])
        self.assertIsNone(desk.intake_desk.ledger.latest("INTAKE"))

    def test_handoff_form_defaults_to_practice_permissions(self) -> None:
        desk = self._new_case_desk("defaults")
        result = desk.issue_handoff_form(
            disk_root=self.disks["second"],
            case_id="DEFAULT",
            source="s",
            generation="g",
            signed_by="t",
            collection_mode=authz.COW_MODE,
            readable_blocks=["DIRECTORY", "JOURNAL", "LAYOUT", "BLK001"],
            page_ranges=["P001", "P002"],
            permissions=None,
            handout_id="DN",
            services=[authz.COW_MODE],
            class_roster=["applicant"],
            teacher_signature_valid=True,
            material_present=True,
            seat_available=True,
        )
        self.assertTrue(result["issued"])
        version = desk._handout("DN")["payload"]["issued_versions"][authz.COW_MODE]
        self.assertIn("P001", version["issued_pages"])
        self.assertIn("P002", version["issued_pages"])

    def test_minimal_continuation_records_environment_and_progress(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.set_cell_requirement(task_id="jia:H1", cell=1, page_id="P100")
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="jia-1", submitted_by="jia")
        desk.submit_progress(task_id="jia:H1")
        confirmed = desk.confirm_minimal_continuation(task_id="jia:H1", cells=[1], by="class-coordinator")
        self.assertTrue(confirmed["confirmed"])
        self.assertEqual(confirmed["environment"]["manifest_sha256"], desk._intake()["payload"]["manifest_sha256"])
        record = desk.ledger.get(confirmed["record"])
        self.assertIsNotNone(record["payload"]["submitted_progress"])
        self.assertTrue(record["payload"]["unaffected_students_need_no_redo"])

    def test_plan_cell_three_seat_orders_by_evidence(self) -> None:
        desk = self.build_class(roster=("jia", "yi"))
        desk.register_participant("makeup01", role="makeup")
        for person in ("jia", "yi"):
            desk.set_cell_requirement(task_id=f"{person}:H1", cell=3, page_id="P301")
        desk.withdraw_page_reference(page_id="P301", scope="task", task_id="jia:H1", by="指导教师")
        plan = desk.plan_cell_three_seat(task_ids=["jia:H1", "yi:H1"], makeup_person_id="makeup01")
        self.assertEqual(plan["order"][0]["person_id"], "yi")
        self.assertEqual(plan["makeup_person_id"], "makeup01")
        self.assertIn("cell 3", plan["makeup_slot"])

    def test_withdraw_submission_then_resubmit(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.set_cell_requirement(task_id="jia:H1", cell=1, page_id="P100")
        desk.submit_cell_process(task_id="jia:H1", cell=1, page_id="P100", content="jia-1", submitted_by="jia")
        self.assertTrue(desk.submit_progress(task_id="jia:H1")["submitted"])
        desk.withdraw_submission(task_id="jia:H1", by="jia")
        office = desk.academic_office_view()["held"][0]
        self.assertEqual(office["status"], "withdrawn")
        self.assertTrue(desk.submit_progress(task_id="jia:H1")["submitted"])

    def test_unauthorized_work_layer_and_revoked_signature_each_block_issuance(self) -> None:
        desk = self.build_class(roster=("jia",))
        # Baseline: material present and teacher signed -> issuance succeeds.
        baseline = desk.reattempt_issue_from_entrance(
            handout_id="H1",
            new_handout_id="H-BASE",
            services=[authz.COW_MODE],
            class_roster=["jia"],
            material_present=True,
            teacher_signature_valid=True,
            seat_available=True,
        )
        self.assertTrue(baseline["issued"])

        # Change 1: swap the material for an unauthorized work layer; the
        # teacher signature stays valid, yet issuance must be blocked.
        desk.set_material_state(authorized=False, description="未经许可的工作层")
        blocked_material = desk.reattempt_issue_from_entrance(
            handout_id="H-BASE",
            new_handout_id="H-MATERIAL",
            services=[authz.COW_MODE],
            class_roster=["jia"],
            material_present=True,
            teacher_signature_valid=True,
            seat_available=True,
        )
        self.assertFalse(blocked_material["issued"])
        self.assertIn("MATERIAL_UNAUTHORIZED_WORK_LAYER", blocked_material["problems"])

        # Change 2: restore the material, but revoke the teacher signature.
        desk.restore_material()
        restored = desk.reattempt_issue_from_entrance(
            handout_id="H-BASE",
            new_handout_id="H-RESTORED",
            services=[authz.COW_MODE],
            class_roster=["jia"],
            material_present=True,
            teacher_signature_valid=True,
            seat_available=True,
        )
        self.assertTrue(restored["issued"])

        desk.revoke_teacher_signature(handout_id="H-RESTORED", by="校长", reason="签发权撤回")
        blocked_signature = desk.reattempt_issue_from_entrance(
            handout_id="H-RESTORED",
            new_handout_id="H-SIGNED",
            services=[authz.COW_MODE],
            class_roster=["jia"],
            material_present=True,
            teacher_signature_valid=True,
            seat_available=True,
        )
        self.assertFalse(blocked_signature["issued"])
        self.assertIn("TEACHER_SIGNATURE_INVALID", blocked_signature["problems"])

    # ------------------------------------------------------------------
    # Assistant (助教) takeover scope
    # ------------------------------------------------------------------
    def test_assistant_handover_respects_registered_scope(self) -> None:
        desk = self.build_class(roster=("jia",))
        desk.register_assistant("ta1", scope=["seat", "admission"])
        ok = desk.hand_over_to_assistant(assistant_id="ta1", operations=["seat"], by="classroom")
        self.assertTrue(ok["handed_over"])
        denied = desk.hand_over_to_assistant(assistant_id="ta1", operations=["grade"], by="classroom")
        self.assertFalse(denied["handed_over"])
        self.assertEqual(denied["status"], "OUT_OF_ASSISTANT_SCOPE")

    # ------------------------------------------------------------------
    # Integration with the forensic review desk
    # ------------------------------------------------------------------
    def test_course_source_still_distinguishes_original_and_work_layer(self) -> None:
        desk = self.build_class(roster=("jia",))
        reviewer = ReviewDesk(desk.source_case_dir, "jia")
        original = reviewer.request_entry(name="未重放改名-旧名.txt")
        self.assertEqual(original["conclusion"]["payload"]["status"], "PHYSICAL_PRESENT_AT_INTAKE")
        reviewer.open_legacy()
        reviewer.rename_entry("E100", "课程工作层改名.txt")
        work = reviewer.request_entry(name="课程工作层改名.txt")
        self.assertEqual(work["conclusion"]["payload"]["status"], "INVESTIGATOR_WORK_PRODUCT")
        self.assertNotIn("original_existence_proof", work["conclusion"]["payload"]["result"])


if __name__ == "__main__":
    unittest.main()

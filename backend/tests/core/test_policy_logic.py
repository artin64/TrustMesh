import itertools
import unittest

from app.core.incident_state import IncidentStatus as S, InvalidTransition, Side, manual_targets, validate_transition
from app.core.rbac import Permission as P, Role, can_assign_role, has_permission
from app.core.verification_logic import Outcome, RegistryObservation as Obs, RegistryState as R, decide

H1, H2 = "a" * 64, "b" * 64
SUCCESSFUL_READ = Obs(R.DATA_RETURNED, H1, payload_sha256="c" * 64,
                      registry_checksum="0x" + "c" * 64, blockchain_checksum="0x" + "c" * 64,
                      payload_check="match", blockchain_check="match")


class Rbac(unittest.TestCase):
    def test_least_privilege_matrix(self):
        self.assertFalse(has_permission(Role.VIEWER, P.EVIDENCE_UPLOAD))
        self.assertFalse(has_permission(Role.VIEWER, P.EVIDENCE_DOWNLOAD))
        self.assertTrue(has_permission(Role.VIEWER, P.EVIDENCE_VERIFY))
        self.assertTrue(has_permission(Role.AUDITOR, P.AUDIT_READ))
        self.assertFalse(has_permission(Role.AUDITOR, P.EVIDENCE_DOWNLOAD))
        self.assertFalse(has_permission(Role.AUDITOR, P.INCIDENT_WRITE))
        self.assertTrue(has_permission(Role.SECURITY_ANALYST, P.EVIDENCE_UPLOAD))
        self.assertFalse(has_permission(Role.SECURITY_ANALYST, P.MEMBER_MANAGE))
        self.assertFalse(has_permission(Role.SECURITY_ANALYST, P.AUDIT_READ))
        self.assertTrue(has_permission(Role.SECURITY_ADMIN, P.MEMBER_MANAGE))
        self.assertFalse(has_permission(Role.SECURITY_ADMIN, P.ORG_UPDATE))
        self.assertTrue(all(has_permission(Role.OWNER, p) for p in P))

    def test_unknown_role_has_nothing(self):
        self.assertFalse(has_permission(None, P.INCIDENT_READ))
        self.assertFalse(has_permission("root", P.INCIDENT_READ))

    def test_role_assignment_cannot_escalate(self):
        self.assertTrue(can_assign_role(Role.OWNER, Role.OWNER))
        self.assertTrue(can_assign_role(Role.SECURITY_ADMIN, Role.AUDITOR))
        self.assertFalse(can_assign_role(Role.SECURITY_ADMIN, Role.OWNER))
        self.assertFalse(can_assign_role(Role.SECURITY_ADMIN, Role.SECURITY_ADMIN))
        for role in (Role.SECURITY_ANALYST, Role.AUDITOR, Role.VIEWER):
            self.assertFalse(can_assign_role(role, Role.VIEWER))


class IncidentStateMachine(unittest.TestCase):
    def test_happy_path(self):
        steps = [(S.DRAFT, S.REPORTED, Side.REPORTER), (S.REPORTED, S.NOTIFIED, Side.SYSTEM),
                 (S.NOTIFIED, S.ACKNOWLEDGED, Side.RECIPIENT), (S.ACKNOWLEDGED, S.IN_PROGRESS, Side.RECIPIENT),
                 (S.IN_PROGRESS, S.RESOLVED, Side.REPORTER), (S.RESOLVED, S.CLOSED, Side.REPORTER)]
        for cur, nxt, side in steps:
            validate_transition(cur, nxt, side)

    def test_every_undefined_transition_is_rejected(self):
        defined = {(S.DRAFT, S.REPORTED), (S.REPORTED, S.NOTIFIED), (S.NOTIFIED, S.ACKNOWLEDGED),
                   (S.ACKNOWLEDGED, S.IN_PROGRESS), (S.IN_PROGRESS, S.RESOLVED), (S.RESOLVED, S.IN_PROGRESS),
                   (S.RESOLVED, S.CLOSED)}
        for cur, nxt in itertools.product(S, S):
            if (cur, nxt) in defined:
                continue
            for side in Side:
                with self.assertRaises(InvalidTransition, msg=f"{cur}->{nxt} by {side}"):
                    validate_transition(cur, nxt, side)

    def test_closed_is_terminal(self):
        for nxt in S:
            with self.assertRaises(InvalidTransition):
                validate_transition(S.CLOSED, nxt, Side.REPORTER)

    def test_only_reporter_closes_and_only_recipient_acknowledges(self):
        with self.assertRaises(InvalidTransition):
            validate_transition(S.RESOLVED, S.CLOSED, Side.RECIPIENT)
        with self.assertRaises(InvalidTransition):
            validate_transition(S.NOTIFIED, S.ACKNOWLEDGED, Side.REPORTER)

    def test_manual_requests_cannot_skip_dedicated_actions(self):
        with self.assertRaises(InvalidTransition):
            validate_transition(S.DRAFT, S.REPORTED, Side.REPORTER, manual=True)
        with self.assertRaises(InvalidTransition):
            validate_transition(S.NOTIFIED, S.ACKNOWLEDGED, Side.RECIPIENT, manual=True)
        validate_transition(S.RESOLVED, S.CLOSED, Side.REPORTER, manual=True)
        self.assertEqual(manual_targets(S.RESOLVED, Side.REPORTER), ["in_progress", "closed"])
        self.assertEqual(manual_targets(S.RESOLVED, Side.RECIPIENT), [])


class VerificationDecision(unittest.TestCase):
    def d(self, computed=H1, recorded=H1, reg=SUCCESSFUL_READ, found=True):
        return decide(record_found=found, computed_sha256=computed, recorded_sha256=recorded, registry=reg)

    def test_confirmed_requires_registry_agreement(self):
        self.assertEqual(self.d().outcome, Outcome.INTEGRITY_CONFIRMED)

    def test_registry_read_without_on_chain_checksum_is_never_confirmed(self):
        result = self.d(reg=Obs(R.DATA_RETURNED, H1, payload_check="match", blockchain_check="unavailable"))
        self.assertEqual(result.outcome, Outcome.VERIFICATION_INCOMPLETE)
        self.assertIn("blockchain_checksum_not_confirmed", result.findings)

    def test_on_chain_checksum_mismatch_is_compromised(self):
        result = self.d(reg=Obs(R.DATA_RETURNED, H1, payload_check="match", blockchain_check="mismatch"))
        self.assertEqual(result.outcome, Outcome.INTEGRITY_COMPROMISED)
        self.assertIn("blockchain_checksum_mismatch", result.findings)

    def test_not_found(self):
        self.assertEqual(self.d(found=False).outcome, Outcome.EVIDENCE_NOT_FOUND)

    def test_modified_document_is_compromised_with_or_without_registry(self):
        r = self.d(computed=H2, reg=Obs(R.DATA_RETURNED, H1))
        self.assertEqual(r.outcome, Outcome.INTEGRITY_COMPROMISED)
        self.assertIn("document_differs_from_recorded_hash", r.findings)
        self.assertIn("registry_hash_differs_from_document", r.findings)
        r2 = self.d(computed=H2, reg=Obs(R.UNAVAILABLE))
        self.assertEqual(r2.outcome, Outcome.INTEGRITY_COMPROMISED)
        self.assertEqual(r2.findings, ("document_differs_from_recorded_hash",))

    def test_registry_disagreeing_with_local_record_is_compromised(self):
        r = self.d(reg=Obs(R.DATA_RETURNED, H2))
        self.assertEqual(r.outcome, Outcome.INTEGRITY_COMPROMISED)
        self.assertIn("registry_hash_differs_from_recorded_hash", r.findings)

    def test_tampered_local_record_with_original_document_is_still_flagged(self):
        r = self.d(computed=H1, recorded=H2, reg=Obs(R.DATA_RETURNED, H1))
        self.assertEqual(r.outcome, Outcome.INTEGRITY_COMPROMISED)
        self.assertNotIn("registry_hash_differs_from_document", r.findings)

    def test_registry_failures_are_never_reported_as_tampering(self):
        for state in R:
            if state is R.DATA_RETURNED:
                continue
            r = self.d(reg=Obs(state))
            self.assertNotEqual(r.outcome, Outcome.INTEGRITY_COMPROMISED, state)
            self.assertNotEqual(r.outcome, Outcome.INTEGRITY_CONFIRMED, state)
        self.assertEqual(self.d(reg=Obs(R.UNAVAILABLE)).outcome, Outcome.REGISTRY_UNAVAILABLE)
        self.assertEqual(self.d(reg=Obs(R.NOT_CONFIGURED)).outcome, Outcome.REGISTRY_UNAVAILABLE)
        for state in (R.NOT_REGISTERED, R.NOT_FOUND, R.INVALID_RESPONSE):
            self.assertEqual(self.d(reg=Obs(state)).outcome, Outcome.VERIFICATION_INCOMPLETE)

    def test_registry_data_without_hash_is_incomplete(self):
        self.assertEqual(self.d(reg=Obs(R.DATA_RETURNED, None)).outcome, Outcome.VERIFICATION_INCOMPLETE)

    def test_hash_case_is_normalised(self):
        self.assertEqual(self.d(computed=H1.upper()).outcome, Outcome.INTEGRITY_CONFIRMED)


if __name__ == "__main__":
    unittest.main()

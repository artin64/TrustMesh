import unittest
from types import SimpleNamespace as NS

from app.core.incident_state import Side
from app.modules.incidents.access import counterparty_id, evidence_visible, side_of

A, B, C = "org-a", "org-b", "org-c"


def inc(status="draft", notified=B):
    return NS(reporting_organization_id=A, notified_organization_id=notified, status=status)


def ev(owner=A, visibility="private"):
    return NS(owner_organization_id=owner, visibility=visibility)


class Visibility(unittest.TestCase):
    def test_reporter_always_sees_its_incident(self):
        for status in ("draft", "notified", "closed"):
            self.assertEqual(side_of(inc(status), A), Side.REPORTER)

    def test_recipient_cannot_see_drafts_but_sees_reported_incidents(self):
        self.assertIsNone(side_of(inc("draft"), B))
        for status in ("reported", "notified", "acknowledged", "closed"):
            self.assertEqual(side_of(inc(status), B), Side.RECIPIENT)

    def test_third_organization_and_no_organization_see_nothing(self):
        self.assertIsNone(side_of(inc("notified"), C))
        self.assertIsNone(side_of(inc("notified"), None))
        self.assertIsNone(side_of(inc("draft", notified=None), None), "None must never match an unset notified org")

    def test_private_evidence_never_reaches_the_counterparty(self):
        self.assertTrue(evidence_visible(ev(A, "private"), inc("notified"), A))
        self.assertFalse(evidence_visible(ev(A, "private"), inc("notified"), B))
        self.assertTrue(evidence_visible(ev(A, "shared"), inc("notified"), B))

    def test_shared_evidence_of_a_draft_stays_hidden_from_the_recipient(self):
        self.assertFalse(evidence_visible(ev(A, "shared"), inc("draft"), B))

    def test_recipient_owned_evidence_is_visible_to_its_owner(self):
        self.assertTrue(evidence_visible(ev(B, "shared"), inc("notified"), B))

    def test_outsiders_never_see_evidence(self):
        self.assertFalse(evidence_visible(ev(A, "shared"), inc("notified"), C))

    def test_counterparty(self):
        self.assertEqual(counterparty_id(inc("notified"), A), B)
        self.assertEqual(counterparty_id(inc("notified"), B), A)


if __name__ == "__main__":
    unittest.main()

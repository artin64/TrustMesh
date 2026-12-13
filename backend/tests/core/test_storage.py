import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.core.storage import Storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.st = Storage(self.root)

    def test_commit_is_atomic_private_and_extensionless(self):
        tmp, fh = self.st.open_temp()
        fh.write(b"evidence")
        fh.close()
        key = self.st.commit(tmp)
        self.assertFalse(tmp.exists())
        path = self.st.path_for(key)
        self.assertEqual(path.read_bytes(), b"evidence")
        self.assertEqual(path.suffix, "")
        if os.name == "nt":
            # icacls /save emits the DACL as SDDL, so check actual Windows ACLs
            # rather than POSIX mode bits (which Windows does not implement).
            acl_file = self.root / "acl.txt"
            subprocess.run(
                ["icacls", str(path), "/save", str(acl_file)],
                check=True, capture_output=True, text=True,
            )
            sddl = acl_file.read_text(encoding="utf-16-le", errors="replace")
            sids = set(re.findall(r";;;(S-1-(?:[0-9]+-)+[0-9]+)\)", sddl))
            self.assertRegex(sddl, r"\(A;;FA;;;OW\)")  # Owner Rights; creator owns the file.
            self.assertNotIn("S-1-1-0", sids)  # Everyone
            self.assertNotIn("S-1-5-11", sids)  # Authenticated Users
            self.assertNotIn("S-1-5-32-545", sids)  # BUILTIN\Users
            acl_file.unlink()
        else:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertTrue(self.st.exists(key))
        self.st.delete(key)
        self.assertFalse(self.st.exists(key))
        self.st.delete(key)  # idempotent

    def test_keys_cannot_escape_the_root(self):
        for bad in ("../../etc/passwd", "a" * 31, "A" * 32, "", "../" + "a" * 29, "g" * 32):
            with self.assertRaises(ValueError):
                self.st.path_for(bad)

    def test_discard_temp(self):
        tmp, fh = self.st.open_temp()
        fh.close()
        self.st.discard_temp(tmp)
        self.assertFalse(tmp.exists())
        self.st.discard_temp(tmp)


if __name__ == "__main__":
    unittest.main()

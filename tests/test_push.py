# KTP test_push.py | Tes script push | tests/test_push.py
# File apa: Tes validasi pesan dan penanganan kegagalan perintah Git.
# Fungsi: Memastikan push berhenti saat gagal dan pesan commit aman sebagai argumen.
# Route: Tidak punya route; jalankan python -m unittest discover -s tests.
# Konsep: Git dan input pengguna dimock, tidak mengubah repository.
# Kalau error: Tes gagal menunjukkan script melanjutkan atau mengabaikan error.
# Kapan edit: Tambah regresi untuk alur push Git.
# File berhubungan: push.py.
import io
import subprocess
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import push


class PushScriptTests(unittest.TestCase):
    def test_empty_commit_message_stops_before_running_git(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="   "), \
                patch.object(push, "jalanin") as jalanin, \
                redirect_stdout(output):
            result = push.main()

        self.assertEqual(result, 1)
        jalanin.assert_not_called()
        self.assertIn("Pesan commit tidak boleh kosong", output.getvalue())

    def test_git_failure_stops_remaining_commands(self):
        output = io.StringIO()
        with patch("builtins.input", return_value="update"), \
                patch.object(push, "jalanin", return_value=False) as jalanin, \
                redirect_stdout(output):
            result = push.main()

        self.assertEqual(result, 1)
        jalanin.assert_called_once_with(["git", "add", "."])
        self.assertNotIn("PUSH SELESAI", output.getvalue())

    def test_commit_message_is_passed_as_single_argument(self):
        output = io.StringIO()
        message = 'release "clean"'
        with patch("builtins.input", return_value=message), \
                patch.object(push, "jalanin", return_value=True) as jalanin, \
                redirect_stdout(output):
            result = push.main()

        self.assertEqual(result, 0)
        jalanin.assert_any_call(["git", "commit", "-m", message])
        self.assertIn("PUSH SELESAI", output.getvalue())

    def test_git_command_error_is_reported(self):
        error = subprocess.CalledProcessError(
            1,
            ["git", "push"],
            output="remote output\n",
            stderr="push failed\n",
        )
        output = io.StringIO()
        with patch("subprocess.run", side_effect=error), redirect_stdout(output):
            result = push.jalanin(["git", "push"])

        self.assertFalse(result)
        self.assertIn("remote output", output.getvalue())
        self.assertIn("push failed", output.getvalue())
        self.assertIn("kode 1", output.getvalue())


if __name__ == "__main__":
    unittest.main()

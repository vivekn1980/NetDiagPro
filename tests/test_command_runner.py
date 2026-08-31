import unittest
from engine.command_runner import CommandRunner

class TestCommandRunner(unittest.TestCase):
    def test_successful_command(self):
        # Run standard cmd echo
        exit_code, stdout, stderr, duration = CommandRunner.run_command(["cmd", "/c", "echo NetDiagProTest"], timeout=5.0)
        self.assertEqual(exit_code, 0)
        self.assertIn("NetDiagProTest", stdout)
        self.assertTrue(duration > 0.0)

    def test_command_not_found(self):
        exit_code, stdout, stderr, duration = CommandRunner.run_command(["this_binary_does_not_exist_xyz123"], timeout=5.0)
        self.assertEqual(exit_code, 127)
        self.assertIn("not found", stderr)

    def test_command_timeout(self):
        # Run cmd ping timeout test
        exit_code, stdout, stderr, duration = CommandRunner.run_command(["ping", "-n", "10", "127.0.0.1"], timeout=1.0)
        self.assertEqual(exit_code, -1)
        self.assertIn("timed out", stderr)

    def test_nonzero_exit_code(self):
        exit_code, stdout, stderr, duration = CommandRunner.run_command(["cmd", "/c", "exit 5"], timeout=5.0)
        self.assertEqual(exit_code, 5)

if __name__ == "__main__":
    unittest.main()

import subprocess
import time
import os
import sys
import threading
from typing import List, Dict, Any, Tuple, Optional
from utils.logger import logger

class CommandRunner:
    """
    Safe and robust subprocess execution runner for system CLI commands
    with cooperative thread-safe cancellation support.
    """

    @staticmethod
    def run_command(
        cmd_args: List[str],
        timeout: float = 30.0,
        cancel_event: Optional[threading.Event] = None
    ) -> Tuple[int, str, str, float]:
        """
        Executes a command safely with cancellation and timeout monitoring.

        Args:
            cmd_args: List of command arguments (e.g. ["ping", "-n", "4", "google.com"])
            timeout: Maximum allowed execution time in seconds.
            cancel_event: Optional threading.Event signaling cancellation request.

        Returns:
            Tuple of (exit_code, stdout_str, stderr_str, duration_seconds)
        """
        if not cmd_args or not isinstance(cmd_args, list):
            return -1, "", "Invalid command parameters provided.", 0.0

        cmd_str = " ".join(cmd_args)
        logger.info(f"Executing command: {cmd_str} (timeout={timeout}s)")

        start_time = time.time()

        # Windows-specific process flags to prevent popping console window
        startupinfo = None
        creationflags = 0
        if sys.platform == "win32":
            creationflags = subprocess.CREATE_NO_WINDOW
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE

        try:
            process = subprocess.Popen(
                cmd_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                startupinfo=startupinfo,
                creationflags=creationflags
            )

            while True:
                # 1. Check for cancellation request
                if cancel_event and cancel_event.is_set():
                    logger.warning(f"Command execution cancelled by user: '{cmd_str}'")
                    try:
                        process.terminate()
                        process.wait(timeout=1.0)
                    except (subprocess.TimeoutExpired, Exception):
                        try:
                            process.kill()
                        except Exception:
                            pass

                    raw_stdout, raw_stderr = process.communicate()
                    duration = time.time() - start_time
                    stdout_str = CommandRunner._decode_output(raw_stdout)
                    stderr_str = "Command execution cancelled by user."
                    return 130, stdout_str, stderr_str, duration

                # 2. Check process completion
                if process.poll() is not None:
                    raw_stdout, raw_stderr = process.communicate()
                    duration = time.time() - start_time
                    exit_code = process.returncode if process.returncode is not None else 0
                    stdout_str = CommandRunner._decode_output(raw_stdout)
                    stderr_str = CommandRunner._decode_output(raw_stderr)
                    logger.info(f"Command finished: {cmd_args[0]} (exit_code={exit_code}, duration={duration:.2f}s)")
                    return exit_code, stdout_str, stderr_str, duration

                # 3. Check for timeout expiry
                if (time.time() - start_time) > timeout:
                    try:
                        process.kill()
                    except Exception:
                        pass
                    raw_stdout, raw_stderr = process.communicate()
                    duration = time.time() - start_time
                    stdout_str = CommandRunner._decode_output(raw_stdout)
                    stderr_str = CommandRunner._decode_output(raw_stderr)
                    error_msg = f"Command timed out after {timeout} seconds.\n{stderr_str}"
                    logger.warning(f"Command timeout: {cmd_str}")
                    return -1, stdout_str, error_msg, duration

                time.sleep(0.05)

        except FileNotFoundError:
            duration = time.time() - start_time
            error_msg = f"Command binary not found on system PATH: '{cmd_args[0]}'"
            logger.error(error_msg)
            return 127, "", error_msg, duration

        except Exception as e:
            duration = time.time() - start_time
            error_msg = f"Unexpected execution error running '{cmd_str}': {str(e)}"
            logger.error(error_msg)
            return -1, "", error_msg, duration

    @staticmethod
    def _decode_output(raw_bytes: bytes) -> str:
        """Decode raw process byte output using multiple encoding fallbacks."""
        if not raw_bytes:
            return ""

        encodings = ["utf-8", "cp1252", "oem", "latin-1"]
        for enc in encodings:
            try:
                return raw_bytes.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue

        return raw_bytes.decode("utf-8", errors="replace")

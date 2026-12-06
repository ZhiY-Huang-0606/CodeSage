"""Docker sandbox executor for safe code execution and testing."""

from __future__ import annotations

import json
import logging
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from codesage.config import settings

logger = logging.getLogger(__name__)


@dataclass
class SandboxResult:
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    execution_time_ms: float
    error: Optional[str] = None


class DockerSandbox:
    """Execute code in an isolated Docker container."""

    def __init__(self, image: str = None, timeout: int = None,
                 max_memory: str = None, max_cpu: int = None):
        self.image = image or settings.sandbox_image
        self.timeout = timeout or settings.sandbox_timeout
        self.max_memory = max_memory or settings.sandbox_max_memory
        self.max_cpu = max_cpu or settings.sandbox_max_cpu
        self._docker_available: Optional[bool] = None

    @property
    def docker_available(self) -> bool:
        if self._docker_available is None:
            try:
                import docker
                docker.from_env().ping()
                self._docker_available = True
            except Exception:
                self._docker_available = False
        return self._docker_available

    def run_code(self, code: str, language: str,
                 stdin: str = "", timeout: int = None) -> SandboxResult:
        """Execute code in a sandboxed Docker container."""
        if not self.docker_available:
            return self._run_local_fallback(code, language, stdin, timeout)

        import docker as docker_lib
        client = docker_lib.from_env()
        to = timeout or self.timeout

        lang_config = self._language_config(language)
        if not lang_config:
            return SandboxResult(False, -1, "", f"Unsupported language: {language}",
                                0, "Language not supported")

        cmd = lang_config["cmd"].format(filename=lang_config["filename"])
        source_file = code.encode("utf-8")

        try:
            container = client.containers.run(
                self.image,
                command=["sh", "-c", f"cat > {lang_config['filename']} && {cmd}"],
                stdin_open=True,
                network_disabled=True,
                mem_limit=self.max_memory,
                cpu_count=self.max_cpu,
                read_only=True,
                tmpfs={"/tmp": "size=100m,mode=1777"},
                detach=True,
                remove=False,
            )

            socket = container.attach_socket(params={
                "stdin": 1, "stdout": 1, "stderr": 1, "stream": 1
            })

            # Send source code
            import socket as sock_lib
            if hasattr(socket, '_sock'):
                socket._sock.sendall(source_file)
                socket._sock.shutdown(sock_lib.SHUT_WR)

            t0 = time.perf_counter()
            try:
                result = container.wait(timeout=to)
                elapsed = (time.perf_counter() - t0) * 1000
                stdout = container.logs(stdout=True, stderr=False).decode(
                    "utf-8", errors="replace")
                stderr = container.logs(stdout=False, stderr=True).decode(
                    "utf-8", errors="replace")
            except Exception:
                container.kill()
                result = {"StatusCode": 137}
                elapsed = to * 1000
                stdout = ""
                stderr = "Execution timed out"

            container.remove(force=True)

            return SandboxResult(
                success=result.get("StatusCode") == 0,
                exit_code=result.get("StatusCode", -1),
                stdout=stdout,
                stderr=stderr,
                execution_time_ms=elapsed,
            )

        except Exception as e:
            logger.error("Docker sandbox error: %s", e)
            return SandboxResult(False, -1, "", str(e), 0, str(e))

    def run_tests(self, test_file: str, language: str,
                  timeout: int = None) -> SandboxResult:
        """Run a test file in the sandbox."""
        with open(test_file, "r", encoding="utf-8") as f:
            code = f.read()
        return self.run_code(code, language, timeout=timeout)

    def _run_local_fallback(self, code: str, language: str,
                           stdin: str, timeout: int) -> SandboxResult:
        """Fallback: run locally for simple syntax/unit tests (no real sandbox)."""
        # Only supports Python for local fallback
        if language != "python":
            return SandboxResult(False, -1, "",
                                f"Sandbox not available for {language}", 0)

        import subprocess
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as f:
            f.write(code)
            tmpfile = f.name

        try:
            t0 = time.perf_counter()
            result = subprocess.run(
                ["python", tmpfile],
                capture_output=True, text=True,
                timeout=timeout or 30,
            )
            elapsed = (time.perf_counter() - t0) * 1000

            return SandboxResult(
                success=result.returncode == 0,
                exit_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                execution_time_ms=elapsed,
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(False, -1, "", "Timeout", 0, "Execution timed out")
        except Exception as e:
            return SandboxResult(False, -1, "", str(e), 0, str(e))
        finally:
            Path(tmpfile).unlink(missing_ok=True)

    def _language_config(self, language: str) -> Optional[dict]:
        configs = {
            "python": {
                "filename": "/tmp/code.py",
                "cmd": "python3 /tmp/code.py",
                "image_tag": "python:3.11-slim",
            },
            "javascript": {
                "filename": "/tmp/code.js",
                "cmd": "node /tmp/code.js",
                "image_tag": "node:20-slim",
            },
            "java": {
                "filename": "/tmp/Main.java",
                "cmd": "javac /tmp/Main.java && java -cp /tmp Main",
                "image_tag": "openjdk:17-slim",
            },
            "c": {
                "filename": "/tmp/code.c",
                "cmd": "gcc /tmp/code.c -o /tmp/a.out && /tmp/a.out",
                "image_tag": "gcc:13",
            },
            "cpp": {
                "filename": "/tmp/code.cpp",
                "cmd": "g++ /tmp/code.cpp -o /tmp/a.out && /tmp/a.out",
                "image_tag": "gcc:13",
            },
            "go": {
                "filename": "/tmp/code.go",
                "cmd": "go run /tmp/code.go",
                "image_tag": "golang:1.22-slim",
            },
            "rust": {
                "filename": "/tmp/code.rs",
                "cmd": "rustc /tmp/code.rs -o /tmp/a.out && /tmp/a.out",
                "image_tag": "rust:1.78-slim",
            },
            "php": {
                "filename": "/tmp/code.php",
                "cmd": "php /tmp/code.php",
                "image_tag": "php:8.3-cli",
            },
            "ruby": {
                "filename": "/tmp/code.rb",
                "cmd": "ruby /tmp/code.rb",
                "image_tag": "ruby:3.3-slim",
            },
        }
        return configs.get(language)

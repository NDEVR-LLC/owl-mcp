"""Run each suite with separate import state, fresh storage and no OWL configuration."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    gateway = Path(__file__).resolve().parent / "Scripts" / "owl-mcp"
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("OWL_", "NDEVR_")) and not k.lower().endswith("_proxy")}
        env.update(HOME=home, USERPROFILE=home, NO_PROXY="*", OWL_MCP_BASE="http://127.0.0.1:1",
                   OWL_MCP_TOKEN_DB=str(Path(home) / "test.sqlite"))
        for suite in ("test_mcp_server.py", "test_mcp_oauth.py", "test_gateway_client.py"):
            print(suite, flush=True)
            status = subprocess.run([sys.executable, "-I", "-S", "-B", str(gateway / suite)],
                                    env=env, cwd=home).returncode
            if status:
                return status
    return 0


if __name__ == "__main__":
    sys.exit(main())

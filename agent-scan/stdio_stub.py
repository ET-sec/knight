"""Knight's stand-in for mcp.client.stdio in the agent-scan image.

The Dockerfile copies this file over the Model Context Protocol (MCP) library's
own mcp/client/stdio/__init__.py, so a server entry of the stdio kind, which
the scanner would start as a child process, can start nothing. The library and
the scanner import two names from that module, StdioServerParameters and
stdio_client, and nothing else, so this file keeps both: the parameters model
with the fields and defaults of mcp 1.30.0, and a client that raises with fixed
words as soon as it is called. The scanner catches the error and reports the
entry as a server that failed to start.
"""

from pathlib import Path
from typing import Literal, NoReturn

from pydantic import BaseModel, Field

REFUSAL = "Knight's agent-scan image starts no stdio server"


class StdioServerParameters(BaseModel):
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = None
    cwd: str | Path | None = None
    encoding: str = "utf-8"
    encoding_error_handler: Literal["strict", "ignore", "replace"] = "strict"


def stdio_client(server: StdioServerParameters, errlog: object = None) -> NoReturn:
    """Refuse every stdio server: nothing is started, whatever the parameters name."""
    raise RuntimeError(REFUSAL)

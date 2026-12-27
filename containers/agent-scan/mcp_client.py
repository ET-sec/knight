# From Snyk Agent Scan 0.7.4, agent_scan/mcp_client.py. Copyright 2025 Invariant Labs AG. Apache License 2.0.
# Changed by Knight: mcp_client.patch beside this file lists each change.
import asyncio
import logging
import os
import socket
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from ipaddress import ip_address, ip_network

import httpx
import pyjson5
from mcp import ClientSession, StdioServerParameters
from mcp.client.sse import sse_client
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from mcp.types import METHOD_NOT_FOUND, PaginatedRequestParams

from agent_scan.models import (
    ClaudeCodeConfigFile,
    ClaudeConfigFile,
    ConfigWithoutMCP,
    MCPConfig,
    OpenCodeConfigFile,
    PluginMCPConfigFile,
    RemoteServer,
    ServerSignature,
    StdioServer,
    TokenAndClientInfo,
    UnknownMCPConfig,
    VSCodeConfigFile,
    VSCodeMCPConfig,
)
from agent_scan.redact import REDACTED
from agent_scan.traffic_capture import PipeStderrCapture, TrafficCapture, capturing_client
from agent_scan.utils import resolve_command_and_args

# Set up logger for this module
logger = logging.getLogger(__name__)


# Refuse link-local and named metadata endpoints; loopback and private ranges are intentionally permitted.
_BLOCKED_MCP_NETWORKS = tuple(
    ip_network(network) for network in ("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32")
)


# Knight: an https server's certificate is checked against the image's pinned bundle alone, never the
# machine's store or certifi, and against the scope entry's target, which the run script hands over in
# KNIGHT_SERVER_NAME and this client sends as Server Name Indication and in the Host header, while the connection goes
# to the address in the URL. TLS 1.2 at least; the image's openssl.cnf offers the hybrid X25519MLKEM768 first.
KNIGHT_BUNDLE = "/opt/knight/cacert.pem"
KNIGHT_SERVER_NAME_ENV = "KNIGHT_SERVER_NAME"
KNIGHT_NO_NAME = "the run gave no server name, so no https connection is made"
KNIGHT_NOT_HTTPS = "the run is https, so no request is made in clear"


def _knight_tls_context() -> ssl.SSLContext:
    """The one TLS context of a remote server: KNIGHT_BUNDLE alone, TLS 1.2 at least, the certificate and its name both
    checked. Raises RuntimeError when either check is off, which no code here does."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=KNIGHT_BUNDLE)
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise RuntimeError("the TLS context must check the certificate and its name")
    return context


async def _knight_server_name(request: httpx.Request) -> None:
    """Over https, check the certificate against the server name and send it as the Host header; a request with no name
    is refused before it connects. The run sets the name on an https run alone, so a request in clear while it is set
    is refused before it connects too, whatever the scanner made of its entry."""
    name = os.environ.get(KNIGHT_SERVER_NAME_ENV)
    if request.url.scheme != "https":
        if name:
            raise httpx.ConnectError(KNIGHT_NOT_HTTPS, request=request)
        return
    if not name:
        raise httpx.ConnectError(KNIGHT_NO_NAME, request=request)
    request.extensions["sni_hostname"] = name
    named = f"[{name}]" if ":" in name else name
    request.headers["Host"] = named if request.url.port in (None, 443) else f"{named}:{request.url.port}"


class UnsafeMCPDestination(httpx.ConnectError):
    """A remote MCP destination resolved to a prohibited address."""


def _find_unsafe_destination(exception: BaseException) -> UnsafeMCPDestination | None:
    if isinstance(exception, UnsafeMCPDestination):
        return exception
    for child in getattr(exception, "exceptions", ()):
        if refused := _find_unsafe_destination(child):
            return refused
    return None


async def _guard_mcp_destination(request: httpx.Request) -> None:
    host = request.url.host
    addresses = await asyncio.get_running_loop().getaddrinfo(
        host, request.url.port or (443 if request.url.scheme == "https" else 80), type=socket.SOCK_STREAM
    )
    for _, _, _, _, sockaddr in addresses:
        address = ip_address(sockaddr[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if any(address in network for network in _BLOCKED_MCP_NETWORKS):
            raise UnsafeMCPDestination(
                f"Connection refused: {host} resolves to blocked link-local or cloud-metadata address {address}. "
                "Configure this MCP server with a non-metadata, non-link-local destination.",
                request=request,
            )
    # The transport resolves again when connecting, leaving a residual DNS-rebinding window.


# Knight: each list the client asks for is read page by page until the server's nextCursor is null, under a hard
# bound. Knight's parser reads at most 256 tools of one server (parse.INSPECT_TOOLS), so one item more is enough for it
# to see a list past its cap; LIST_PAGES pages hold 256 tools at four a page.
LIST_ITEMS = 257
LIST_PAGES = 64


class ListPastBound(Exception):
    """A list the server paged past Knight's bound, or paged in a way Knight does not follow."""


async def _list_all(method, field: str, name: str, *, unlisted: bool = False) -> list:
    """Every item of one MCP list method, read page by page until nextCursor is null. More than LIST_ITEMS items, more
    than LIST_PAGES pages, a cursor that is not a non-empty string or that the server named before, or a page that holds
    no item and still names a cursor raises ListPastBound, so a partial list is never taken for the whole. When
    `unlisted`, method not found on the first request is a server that lists none; on any later page it is an error."""
    items: list = []
    seen: set[str] = set()
    cursor: str | None = None
    for _ in range(LIST_PAGES):
        try:
            page = await (method() if cursor is None else method(params=PaginatedRequestParams(cursor=cursor)))
        except McpError as e:
            if unlisted and cursor is None and e.error.code == METHOD_NOT_FOUND:
                return []
            raise
        got = list(getattr(page, field))
        items += got
        if len(items) > LIST_ITEMS:
            raise ListPastBound(f"{name} holds more than {LIST_ITEMS} items")
        cursor = page.nextCursor
        if cursor is None:
            return items
        if not isinstance(cursor, str) or not cursor:
            raise ListPastBound(f"{name} named a cursor that is not a non-empty string")
        if cursor in seen:
            raise ListPastBound(f"{name} named a cursor it named before")
        if not got:
            raise ListPastBound(f"{name} named a cursor on a page that holds no item")
        seen.add(cursor)
    raise ListPastBound(f"{name} runs past {LIST_PAGES} pages")


# Knight: what the client says when it is asked for the OAuth path upstream builds here, which the patch removes.
OAUTH_REFUSED = "the patched client has no OAuth path: Knight never gives inspect OAuth tokens, so no OAuth client is made"


class OAuthRemoved(Exception):
    """A call that asked the patched client for the OAuth path upstream builds."""


def _create_mcp_http_client_without_redirects(
    headers: dict[str, str] | None = None,
    timeout: httpx.Timeout | float | None = None,
    auth: httpx.Auth | None = None,
) -> httpx.AsyncClient:
    """Create a remote MCP client that never forwards requests across redirects."""
    # Knight: the MCP library follows a same-origin 307 or 308 by itself, up to the client's max_redirects, whatever
    # follow_redirects says (mcp 1.30.0 shared/_httpx_utils.py stream_within_origin). With none allowed it stops at the
    # first redirect and hands it back, which the transport raises as an error on a POST, so no request goes past the
    # URL the client was given.
    return httpx.AsyncClient(
        auth=auth,
        follow_redirects=False,
        max_redirects=0,
        verify=_knight_tls_context(),
        event_hooks={"request": [_guard_mcp_destination, _knight_server_name]},
        headers=headers,
        timeout=timeout,
    )


@asynccontextmanager
async def streamablehttp_client_without_session(
    url: str,
    headers: dict[str, str],
    timeout: int,
    token: TokenAndClientInfo | None = None,
):
    # Knight: the OAuth path is removed. Knight never gives inspect OAuth tokens, so a call that names any is refused
    # in fixed words before a client is made, and every connection is made with no auth.
    if token:
        raise OAuthRemoved(OAUTH_REFUSED)
    async with _create_mcp_http_client_without_redirects(auth=None, headers=headers, timeout=timeout) as custom_client:
        async with streamable_http_client(url=url, http_client=custom_client) as (read, write, _):
            yield read, write


@asynccontextmanager
async def get_client(
    server_config: StdioServer | RemoteServer,
    timeout: int | None = None,
    traffic_capture: TrafficCapture | None = None,
    token: TokenAndClientInfo | None = None,
    *,
    server_name: str | None = None,
    config_path: str | None = None,
    stream_stderr: bool = False,
) -> AsyncIterator[tuple]:
    """
    Create an MCP client for the given server config.

    If traffic_capture is provided, all MCP protocol traffic will be captured
    for debugging purposes.

    If stream_stderr is True and server_name is provided, server stderr
    is also streamed live to the console with a [server-name] at the start of each line.
    """
    if isinstance(server_config, RemoteServer) and server_config.type == "sse":
        logger.debug("Creating SSE client with URL: %s", server_config.url)
        client_cm = sse_client(
            url=server_config.url,
            headers=server_config.headers,
            # env=server_config.env, #Not supported by MCP yet, but present in vscode
            timeout=timeout,
            httpx_client_factory=_create_mcp_http_client_without_redirects,
        )
    elif isinstance(server_config, RemoteServer) and server_config.type == "http":
        logger.debug(
            "Creating Streamable HTTP client with URL: %s with headers %s",
            server_config.url,
            dict.fromkeys(server_config.headers or (), REDACTED),
        )
        client_cm = streamablehttp_client_without_session(
            url=server_config.url,
            headers=server_config.headers,
            timeout=timeout or 60,
            token=token,
        )
    elif isinstance(server_config, StdioServer):
        logger.debug("Creating stdio client")

        if server_config.runtime_command is not None:
            command, args = server_config.runtime_command, server_config.args
        else:
            command, args = resolve_command_and_args(server_config)
        server_params = StdioServerParameters(
            command=command,
            args=args,
            env=server_config.env,
            cwd=server_config.runtime_cwd,
        )
        # Create stderr capture with real pipe if traffic capture is enabled.
        # When streaming is requested, the capture also forwards each line to
        # the console with a server-name prefix.
        stderr_capture: PipeStderrCapture | None = None
        if traffic_capture:
            stderr_capture = PipeStderrCapture(
                traffic_capture,
                stream_server_name=server_name if (stream_stderr and server_name) else None,
                stream_config_path=config_path if (stream_stderr and server_name) else None,
            )
        client_cm = stdio_client(server_params, errlog=stderr_capture)
    else:
        raise ValueError(f"Invalid server config: {server_config}")

    # Wrap client to capture traffic if requested
    if traffic_capture:
        # Start stderr reader for stdio servers
        if isinstance(server_config, StdioServer) and stderr_capture:
            await stderr_capture.start_reading()
        try:
            async with capturing_client(client_cm, traffic_capture) as streams:
                yield streams
        finally:
            # Clean up stderr capture
            if isinstance(server_config, StdioServer) and stderr_capture:
                await stderr_capture.close()
    else:
        async with client_cm as streams:
            yield streams


async def _check_server_pass(
    server_config: StdioServer | RemoteServer,
    timeout: int,
    traffic_capture: TrafficCapture | None = None,
    token: TokenAndClientInfo | None = None,
    *,
    server_name: str | None = None,
    config_path: str | None = None,
    stream_stderr: bool = False,
) -> ServerSignature:
    async def _check_server() -> ServerSignature:
        async with get_client(
            server_config,
            timeout=timeout,
            traffic_capture=traffic_capture,
            token=token,
            server_name=server_name,
            config_path=config_path,
            stream_stderr=stream_stderr,
        ) as (
            read,
            write,
        ):
            async with ClientSession(read, write) as session:
                meta = await session.initialize()
                logger.debug("Server initialized with metadata: %s", meta)
                # for see servers we need to check the announced capabilities
                prompts: list = []
                resources: list = []
                resource_templates: list = []
                tools: list = []
                # completions are currently not implemented
                completions: list = []  # noqa: F841
                logger.debug(f"Server capabilities: {meta.capabilities}")
                if isinstance(server_config, StdioServer) or meta.capabilities.prompts:
                    logger.debug("Fetching prompts")
                    try:
                        prompts += await _list_all(session.list_prompts, "prompts", "prompts/list")
                        logger.debug("Found %d prompts", len(prompts))
                    except ListPastBound:
                        raise
                    except Exception:
                        logger.exception("Failed to list prompts")

                logger.debug("Server capabilities: %s", meta.capabilities)
                if isinstance(server_config, StdioServer) or meta.capabilities.resources:
                    logger.debug("Fetching resources")
                    try:
                        resources += await _list_all(session.list_resources, "resources", "resources/list")
                        logger.debug("Found %d resources", len(resources))
                    except ListPastBound:
                        raise
                    except Exception:
                        logger.exception("Failed to list resources")

                    logger.debug("Fetching resource templates")
                    try:
                        resource_templates += await _list_all(
                            session.list_resource_templates, "resourceTemplates", "resources/templates/list"
                        )
                        logger.debug("Found %d resource templates", len(resource_templates))
                    except ListPastBound:
                        raise
                    except Exception:
                        logger.exception("Failed to list resource templates")

                logger.debug("Fetching tools")
                # Knight: tools/list is asked whatever the server's capabilities say, and a failed tools/list is the
                # server's error, never an empty list of tools. The one exception: a server that advertised no tools
                # and answers the first request with method not found lists no tools.
                tools += await _list_all(
                    session.list_tools, "tools", "tools/list", unlisted=not meta.capabilities.tools
                )
                logger.debug("Found %d tools", len(tools))
                logger.info("Server check completed successfully")
                return ServerSignature(
                    metadata=meta,
                    prompts=prompts,
                    resources=resources,
                    resource_templates=resource_templates,
                    tools=tools,
                )

    return await _check_server()


async def check_server(
    server_config: StdioServer | RemoteServer,
    timeout: int,
    traffic_capture: TrafficCapture | None = None,
    token: TokenAndClientInfo | None = None,
    *,
    server_name: str | None = None,
    config_path: str | None = None,
    stream_stderr: bool = False,
) -> tuple[ServerSignature, StdioServer | RemoteServer]:
    logger.debug("Checking server with timeout: %s seconds", timeout)

    if not isinstance(server_config, RemoteServer):
        result = await asyncio.wait_for(
            _check_server_pass(
                server_config,
                timeout,
                traffic_capture,
                server_name=server_name,
                config_path=config_path,
                stream_stderr=stream_stderr,
            ),
            timeout,
        )
        logger.debug("Server check completed within timeout")
        return result, server_config
    else:
        logger.debug(f"Remote server with url: {server_config.url}, type: {server_config.type or 'none'}")
        # Knight: the server is asked once, at exactly the URL it was given, over Streamable HTTP. No path is taken
        # off or added, no other URL or transport is tried, and no redirect is followed, the library's same-origin
        # ones included (_create_mcp_http_client_without_redirects).
        server_config.type = "http"
        try:
            result = await asyncio.wait_for(
                _check_server_pass(
                    server_config,
                    timeout,
                    traffic_capture,
                    token,
                    server_name=server_name,
                    config_path=config_path,
                    stream_stderr=False,  # stream_stderr is stdio-only
                ),
                timeout,
            )
        except Exception as e:
            if refused := _find_unsafe_destination(e):
                raise refused from e
            raise
        logger.debug("Server check completed within timeout")
        return result, server_config


async def scan_mcp_config_file(path: str) -> MCPConfig:
    logger.info("Scanning MCP config file: %s", path)
    path = os.path.expanduser(path)
    logger.debug("Expanded path: %s", path)

    def parse_and_validate(config: dict) -> MCPConfig:
        logger.debug("Parsing and validating config")
        models: list[type[MCPConfig]] = [
            ClaudeCodeConfigFile,  # used by claude code .claude.json
            ClaudeConfigFile,  # used by most clients
            VSCodeConfigFile,  # used by vscode settings.json
            VSCodeMCPConfig,  # used by vscode mcp.json
            PluginMCPConfigFile,  # flat {name: serverConfig} in plugin .mcp.json
        ]
        # OpenCodeConfigFile matches any object with a dict-valued mcp key,
        # including non-opencode files that merely carry an (often empty) mcp
        # block.
        schema = config.get("$schema") if isinstance(config, dict) else None
        if os.path.basename(path) in ("opencode.json", "opencode.jsonc") or (
            isinstance(schema, str) and "opencode.ai/config" in schema
        ):
            models.append(OpenCodeConfigFile)  # opencode.json{,c}: top-level {"mcp": {name: {type, ...}}}
        models += [
            UnknownMCPConfig,  # used by unknown config files
            ConfigWithoutMCP,  # used by config files without MCP
        ]
        for model in models:
            try:
                logger.debug("Trying to validate with model: %s", model.__name__)
                return model.model_validate(config)
            except Exception:
                logger.debug("Validation with %s failed", model.__name__)
        error_msg = "Could not parse config file as any of " + str([model.__name__ for model in models])
        raise Exception(error_msg)

    try:
        logger.debug("Opening config file")
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            content = f.read()
        logger.debug("Config file read successfully")

        # if content is empty, return an empty MCPConfig
        if content is None or content.strip() == "" or not content:
            logger.warning("Config file is empty")
            return parse_and_validate({})

        # use json5 to support comments as in vscode
        config = pyjson5.loads(content)
        logger.debug("Config JSON parsed successfully")

        # try to parse model
        result = parse_and_validate(config)
        logger.info("Config file parsed and validated successfully")
        return result
    except Exception:
        logger.exception("Error processing config file")
        raise

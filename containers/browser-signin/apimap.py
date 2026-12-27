"""The part of containers/browser/apimap.py the signed-in workflow browser stands on: the launch that sends every http URL to the
recording relay and every other scheme to the dead proxy, and how the relay's own answers are told from the target's.

Each statement below the imports is containers/browser/apimap.py's, word for word, and tests/test_browser_signin.py fails when one
differs. Change it there first, then here. "The mapper" in the text is containers/browser/apimap.py, which this image does not hold.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any


def _load_browse() -> Any:
    """browse.py, from the file beside this one. The image runs both under python3 -I, which puts no script folder on
    the import path, so the one module this shares is loaded by its path and by nothing else."""
    spec = importlib.util.spec_from_file_location("knight_browse", Path(__file__).with_name("browse.py"))
    if spec is None or spec.loader is None:
        raise ImportError("browse.py is not beside apimap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


browse = _load_browse()
# The relay beside the browser, in the guard's namespace (sandbox/proxy/relay.py LISTEN_HOST and relaycall.PORT, which a test
# holds this equal to; this file cannot import Knight). Every http URL goes to it, and every other scheme, ws and wss
# first, goes to browse.py's dead proxy (the fallback form), so no scheme goes direct.
RELAY = "127.0.0.1:3128"
PROXY_RULES = f"http={RELAY};socks={browse.PROXY_RULES}"
# Playwright 1.66.1's own --disable-features list, in its order (chromiumSwitches.ts in the wheel containers/browser/tool.lock
# pins). Playwright puts a launch's switches after its own and Chromium keeps a switch's last value, so the mapper's
# one list carries this whole, or Playwright's names would be turned back on: PreconnectToSearch among them, without
# which the browser may try www.google.com at its start. HttpsUpgrades and HttpsFirstBalancedModeAutoEnable are
# among them.
PLAYWRIGHT_DISABLED = (
    "AvoidUnnecessaryBeforeUnloadCheckSync", "DestroyProfileOnBrowserClose", "HttpsUpgrades",
    "HttpsFirstBalancedModeAutoEnable", "LensOverlay", "MediaRouter", "PaintHolding",
    "SuppressFullscreenFromUnfocusedView", "ThirdPartyStoragePartitioning", "AvoidCorsURLLoaderRestartOnRedirect",
    "TcpPortRandomizationWin", "OptimizationHints", "NetworkTimeServiceQuerying", "AimEnabled", "PreconnectToSearch",
    "msForceBrowserSignIn", "msEdgeUpdateLaunchServicesPreferredVersion",
)
# The HTTPS-First feature name this launch turns off beside Playwright's list: the one Playwright 1.66.1's
# chrome-headless-shell (Chromium 161.0.8219.4, build 1260) holds, read out of its binary on 2026-12-24, the amd64 and
# the arm64 build alike, which hold no HttpsUpgrades feature and no https-only preference either. Playwright's own list
# turns HttpsFirstBalancedModeAutoEnable off, and HttpsFirstBalancedModeAutoEnableDesktop is no longer in the binary.
# A live probe is the proof that no page is tried over https first.
HTTPS_FIRST = ("HttpsFirstModeV2ForTypicallySecureUsers",)
# The relay's own fixed answers (sandbox/proxy/relay.py `answer` and `ANSWERS`, which a test holds this equal to): a status and
# its reason, with Content-Length 0 and Connection close and no other header. A navigation answered so got nothing from
# the target, so its page did not open. A target that sends these very bytes reads as unreached, which claims less.
RELAY_ANSWERS = {400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway"}
RELAY_ANSWER_HEADERS = {"content-length": "0", "connection": "close"}


def relay_answered(response: Any) -> bool:
    """Whether a response the browser got is one of the relay's own fixed answers, not a reply from the target."""
    return RELAY_ANSWERS.get(response.status) == response.status_text and dict(response.headers) == RELAY_ANSWER_HEADERS


def launch_args(origin: Any) -> list[str]:
    """browse.py's switches with the relay's rules in place of its own: every http URL to the relay, every other
    scheme to the dead proxy, and <-loopback> the bypass list's one entry, so nothing goes direct, the origin and
    loopback included; the resolver rule's catch-all excludes the relay's own address, which Chromium otherwise maps
    to nothing as it maps every name; then the one --disable-features list. browse.launch_args is unchanged.
    A base list without exactly one of each switch the mapper rewrites is refused, so the launch fails
    rather than run with no proxy rule."""
    host = RELAY.rpartition(":")[0]
    mine = {"--proxy-server=": lambda arg: f"--proxy-server={PROXY_RULES}",
            "--proxy-bypass-list=": lambda arg: "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=": lambda arg: f"{arg}, EXCLUDE {host}"}
    base = browse.launch_args(origin)
    if sorted(p for arg in base for p in mine if arg.startswith(p)) != sorted(mine):
        raise RuntimeError("browse.py's launch switches do not hold one proxy rule, one bypass list and one resolver rule")
    out = [next((mine[p](arg) for p in mine if arg.startswith(p)), arg) for arg in base]
    return [*out, "--disable-features=" + ",".join((*PLAYWRIGHT_DISABLED, *HTTPS_FIRST))]


def launch(chromium: Any, origin: Any) -> Any:
    """The one way the mapper starts Chromium: after the wait for the container's addresses (browse.settled), headless with no
    channel, which is Playwright's chrome-headless-shell, under Chromium's own sandbox, with launch_args."""
    browse.settled()
    return chromium.launch(headless=True, chromium_sandbox=True, args=launch_args(origin))

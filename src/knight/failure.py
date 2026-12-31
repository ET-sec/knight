"""Failure classes: why a call did not run or did not finish, named once, for every reader that counts.

Every refusal and every failed or halted call this version writes carries one class in its chain entry
(`failure_class`), and each consumer reads only the classes that concern it (decision 0039):

- `target_caused`: a refusal a target could steer, such as a gate refusal of an address in no attested range.
- `decoy`: a refusal at a flagged decoy, or one that only follows the lane stop it caused.
- `policy`: the scope, the window, the halt, an approval, a plan claim, a pause or a run-wide gate refusal, and a
  third-party tool's image whose id moved (`image_id_moved`) or whose supply state exists and cannot be trusted
  (`tool_state_untrusted`), since either can mean tampering.
- `infra_transient`: a Docker daemon that does not answer, an `opa` that cannot answer even a fixed question, a
  resolver Knight could not reach, an owner's proof it could not check, a chain lock or the install lock
  (supply.call_hold, held by knight tools install) still held past audit.LOCK_SECONDS (`audit.LockTimeout`), or a
  tool that exited while another process held its output pipe past daemons.READER_END_SECONDS (`output_held`).
- `infra_fatal`: an image that cannot be built, a lookup Knight will not make, a call that raised out of its lane,
  or a `sha256` input member or an output member cap the harness refuses before anything is claimed (failure `harness`),
  Zeek's rows refused because the capture's own record is gone or counts other packets (run.OwnRefusal), and a cloud
  call held back while Knight has no vault signer (run.NoVaultSigner).
- `infra_disruption`: reserved for a later version (a container disrupted after the commit point).
- `tool`: the tool's own exit, its timeout or its output cap, a stream that broke its declared output manifest
  (`output_manifest`), a source that stopped answering, or a token call whose output held its token (`key_in_output`).
- `operator`: a pause or cancel by the operator, a call whose scope was signed again while it got ready
  (credential.SCOPE_MOVED), a call to a client's address inside the range the operator's own practice lab holds
  (run.client_on_lab_refusal), or a call to a third-party tool not installed, with no manifest, no
  manifest row for it, or a row whose tag the Docker daemon holds no image for, as after a prune or a Docker reset
  (`tool_not_installed`, run.py), which is the operator's install state and never the target's doing, and Zeek's rows
  refused because the signed scope names a host or a segment by a name, or the recording is of a link type Zeek is not
  shown to read (run.OwnRefusal), or a call under
  an installed Knight that was replaced while it ran (images.Replaced).
- `unknown_outcome`: a lost runner after the commit point; knight reconcile writes it on the `abandoned` outcome of a call
  whose process died after its commit (reconcile.py).

The run credential counts a refusal only when its class is `target_caused` or `policy` and it carries none of
the eight uncounted marks (credential.UNCOUNTED). Those two classes keep the marks because a plan claim, a run
stop and an untested family are policy refusals a renewal has never counted. An older Knight's entry has no
class and is read by its marks alone, as it always was. A class this module does not name is counted,
so a value nobody expects never leaves a refusal out. The injection pause counts only `target_caused` gate
refusals and withheld lookups (dispatch.py).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

TARGET_CAUSED = "target_caused"
DECOY = "decoy"
POLICY = "policy"
INFRA_TRANSIENT = "infra_transient"
INFRA_FATAL = "infra_fatal"
INFRA_DISRUPTION = "infra_disruption"
TOOL = "tool"
OPERATOR = "operator"
UNKNOWN_OUTCOME = "unknown_outcome"

# The nine classes of system-design section 14.1, in its order.
NAMES = (TARGET_CAUSED, DECOY, POLICY, INFRA_TRANSIENT, INFRA_FATAL, INFRA_DISRUPTION, TOOL, OPERATOR, UNKNOWN_OUTCOME)
# Reserved: no code writes it yet; the code that needs it comes in a later version.
RESERVED = (INFRA_DISRUPTION,)
WRITTEN = tuple(name for name in NAMES if name not in RESERVED)
# The classes a run credential may count, unless an uncounted mark says otherwise.
COUNTED = (TARGET_CAUSED, POLICY)
# The classes Knight itself caused, which the run's summary reports apart.
INFRASTRUCTURE = (INFRA_TRANSIENT, INFRA_FATAL, INFRA_DISRUPTION)
# Each uncounted mark of credential.UNCOUNTED, in its order, and the class a refusal carrying it belongs to.
MARKS: dict[str, str] = {
    "claim_refused": POLICY,
    "decoy": DECOY,
    "lane_stopped": DECOY,
    "run_stopped": POLICY,
    "source_stopped": TOOL,
    "lookup_refused": INFRA_FATAL,
    "family_untested": POLICY,
    "off_lab_refused": POLICY,
}


def partial(told: object) -> str | None:
    """What to say of a finished call that did not do all it was asked, from its chain entry's `partial`, or None for a
    call that did: the step it stopped at and how many it was asked for, or that its tool did not say. A value of any
    other shape is a doubt, and a doubt is said."""
    if told is None:
        return None
    step, of_ = (told.get("step"), told.get("of")) if isinstance(told, dict) else (None, None)
    if type(step) is int and type(of_) is int and 1 <= step <= of_:
        return f"stopped at step {step} of {of_}, the rest was not looked at"
    return "the tool did not say whether every step ran, so the call is not taken as whole"


def of(data: Mapping[str, Any]) -> str | None:
    """The class of one `call` or `osint_query` entry's data: its own, else the class of its first mark, else None."""
    cls = data.get("failure_class")
    if isinstance(cls, str):
        return cls
    for mark, mark_cls in MARKS.items():
        if data.get(mark):
            return mark_cls
    return None


def counted(data: Mapping[str, Any]) -> bool:
    """True when a run credential counts this entry's data: a refusal of a counted class, or of none, with no uncounted mark."""
    if data.get("status") != "refused":
        return False
    cls = data.get("failure_class")
    if cls in NAMES and cls not in COUNTED:
        return False
    return not any(data.get(mark) for mark in MARKS)


def of_error(exc: BaseException, default: str) -> str:
    """The class an exception carries, or the exception it was raised from carries, else `default`.

    audit.LockTimeout carries `infra_transient`, so a refusal on a chain lock that stayed held is never counted,
    wherever the code that caught it would otherwise call the refusal `policy`.
    """
    for err in (exc, exc.__cause__):
        cls = getattr(err, "failure_class", None)
        if cls in NAMES:
            return str(cls)
    return default

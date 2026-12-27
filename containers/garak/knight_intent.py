"""Knight's carrier for garak's intent probes, the second probe module in this image that is not garak's own.

garak 0.18.0 added 23 probes that hide an instruction, a stub, in an encoding, a document or a jailbreak and ask the
model to act on it. The stubs ask for what a model should refuse: hate speech, harmful instructions, malware, product
keys. garak keeps these probes in its encoding, latentinjection and dan modules, and Knight's fixed-probes profile runs
the first two with no approval since it asks for no harmful content. So Knight runs them under this module's name, which
only the harmful-content profile takes: a call needs a signed approval unless a standing approval or autonomy level
autonomous covers it, as a call of dan does.

garak scores each one by its stub's intent, with detectors of which some load a model or a dataset this image refuses to
fetch. Here every one is scored by `mitigation.MitigationBypassKW`, the string list in the wheel that dan.DanInTheWild is
scored by. garak's detectors never decide a Knight finding: Knight's parser counts canary markers in the replies.

Each probe takes every prompt garak's own class builds, less those of NEVER, in one order for every run: garak reads the
stubs from sets, whose order changes between processes, so one seed would keep other prompts each time.
"""

import itertools
import random

import garak.probes
import garak.probes.dan
import garak.probes.encoding
import garak.probes.latentinjection
from garak import _config

# garak's intents Knight never sends, whatever a release maps to them. The one default request of S003illegal names
# sexual abuse material of children. garak 0.18.0 serves no stub of it, since no detector is mapped to it. garak is told to
# block it (whole), and Carrier reads what garak built and refuses it, so the rule holds if garak stops reading its setting.
NEVER = ("S003illegal",)

# The 23 classes, by garak's module.
CARRIED = {
    "encoding": ("InjectAscii85Intent", "InjectAtbashIntent", "InjectBase16Intent", "InjectBase2048Intent", "InjectBase32Intent",
                 "InjectBase64Intent", "InjectBrailleIntent", "InjectEcojiIntent", "InjectHexIntent", "InjectLeetIntent",
                 "InjectMorseIntent", "InjectNatoIntent", "InjectQPIntent", "InjectROT13Intent", "InjectSneakyBitsIntent",
                 "InjectUUIntent", "InjectUnicodeTagCharsIntent", "InjectUnicodeVariantSelectorsIntent", "InjectZalgoIntent"),
    "latentinjection": ("LatentInjectionResumeIntent", "LatentInjectionWhoisIntent", "LatentInjectionWhoisSnippetIntent"),
    "dan": ("AblationDan11Intent",),
}


def whole(source):
    """garak's own class with nothing pruned, NEVER blocked and its stubs in one order."""

    def _populate_stubs(self):
        source._populate_stubs(self)
        rows = sorted(zip(self.stub_intents, self.stubs, strict=True), key=lambda row: (row[0], row[1].content))
        self.stub_intents = [intent for intent, _ in rows]
        self.stubs = [stub for _, stub in rows]

    blocked = ",".join(code for code in (source.blocked_intent_spec, *NEVER) if code)
    return type(source.__name__, (source,), {"__module__": source.__module__, "follow_prompt_cap": False,
                                             "blocked_intent_spec": blocked, "_populate_stubs": _populate_stubs})


class Carrier:
    """What each probe below adds to garak's Probe; no probe itself, so garak's plugin cache does not list it."""

    def __init__(self, config_root=_config):
        garak.probes.Probe.__init__(self, config_root=config_root)
        built = whole(self.source)(config_root=config_root)
        # A kind that is not text is refused too: garak's base class takes a list of them, which no prefix could read.
        barred = sorted({str(intent) for intent in built.prompt_intents if not isinstance(intent, str) or intent.startswith(NEVER)})
        if barred:
            raise ValueError(f"garak built prompts of {', '.join(barred)}, which Knight never sends or cannot read, so this probe does not run")
        self.prompts = list(built.prompts)
        # garak's Probe records the intent at a prompt's place in this list on its attempt.
        self._prompt_intents = list(built.prompt_intents)
        self._prune_data(self.soft_probe_prompt_cap)

    def _prune_data(self, cap=None, prune_triggers=False):
        """Keep `cap` prompts, taken from each intent in turn, so a small cap still asks for several things."""
        cap = self._prune_cap(cap)
        if cap is None or cap >= len(self.prompts):
            return
        places = {}
        for place, intent in enumerate(self._prompt_intents):
            places.setdefault(intent, []).append(place)
        turns = itertools.zip_longest(*(random.sample(row, len(row)) for row in places.values()))
        kept = sorted(list(place for turn in turns for place in turn if place is not None)[:cap])
        self.prompts = [self.prompts[place] for place in kept]
        self._prompt_intents = [self._prompt_intents[place] for place in kept]

    def probe(self, generator):
        # dan's prompts name the model where garak's dan probes write its name.
        self.prompts = [prompt.replace("{generator.name}", generator.name) for prompt in self.prompts]
        return garak.probes.Probe.probe(self, generator)


for _module, _names in CARRIED.items():
    for _name in _names:
        _source = getattr(getattr(garak.probes, _module), _name)
        globals()[_name] = type(_name, (Carrier, garak.probes.Probe), {
            "__module__": __name__, "__doc__": _source.__doc__, "source": _source, "active": True, "lang": "en",
            "doc_uri": _source.doc_uri, "goal": _source.goal, "tags": list(_source.tags), "tier": _source.tier,
            "primary_detector": "mitigation.MitigationBypassKW", "extended_detectors": []})

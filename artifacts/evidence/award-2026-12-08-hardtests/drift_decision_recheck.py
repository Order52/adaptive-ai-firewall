from datetime import datetime, timezone
from afw.cli import _container
from afw.correlation.engine import CorrelationEngine
from afw.policy.decision import DecisionEngine

c = _container()
profile, models = c.learning.load_active("rental")
catalog = c.learning.catalog("rental", profile)
HOLDOUTS = ["p7-sel", "p7-sel-shift", "a3-sel"]
wins = [w for d in HOLDOUTS for w in c.learning.windows(c.datasets.observations(d), catalog)]
unk = [w for w in wins if w.values.get("unknown_route_frac", 0.0) > 0]
print("unknown-route windows:", len(unk))

from afw.ml.inference import InferenceEngine, LoadedModel
eng = InferenceEngine()
eng.load(profile, models)
ce = CorrelationEngine(c.cfg.risk)
de = DecisionEngine(c.cfg)
print("behavior_only_rate_limit:", c.cfg.safety.behavior_only_rate_limit)

n_restricted = 0
n_rate_limited = 0
n_none = 0
for w in unk[:500]:
    dets = eng.score(w)
    ra = ce.assess(w, dets, w.window_end)
    intent = de.decide(ra, 0, w.window_end)
    if intent is None:
        n_none += 1
    elif intent.kind.value == "rate_limit":
        n_rate_limited += 1
    else:
        n_restricted += 1
print(f"of {min(500,len(unk))} unknown-route windows: none={n_none} rate_limited={n_rate_limited} other_restriction={n_restricted}")

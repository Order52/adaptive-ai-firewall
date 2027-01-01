"""Do people who browse out of the scripted order get flagged by the frozen v2 model?"""

import json
import random
import sys
from datetime import timedelta
from pathlib import Path

sys.path[:0] = ["tests", "tests/unit"]
from test_session_detector import T0, replay, req

from afw.ml.session import SessionModel

m = SessionModel.from_json(json.loads((Path(sys.argv[1]) / "model.json").read_text()))
L, C = "/cars", "/cars/{car_id}"


def walk(kind, rng, n=40):
    out, at, r = [], T0, "/"
    for i in range(n):
        out.append(req(i, at, r, path=r.replace("{car_id}", str(rng.randint(1, 40)))))
        at += timedelta(seconds=rng.lognormvariate(1.3, 0.6))
        r = {
            "back_to_list": C if r == L else L,
            "refilter_list": L,
            "only_cars": C,
            "scripted": C if r in (L, C) and i % 7 else ("/" if r == C else L),
        }[kind]
    return out


for kind in ("scripted", "back_to_list", "refilter_list", "only_cars"):
    hit = [f for s in range(40) if (f := replay(m, walk(kind, random.Random(s))))]
    top = max((max(x.score for x in f) for f in hit), default=0)
    print(f"{kind:15} flagged {len(hit)}/40  highest {top}", hit[0][0].drivers[:2] if hit else "")

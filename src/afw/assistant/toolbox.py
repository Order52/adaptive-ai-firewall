"""What the chat assistant can look up, and what it can prepare (ADR-059).

Nothing here changes anything. A tool either reads, or returns a ``Proposal``: a typed action with
the verdict of the same safety check as every other request. The page shows it, and only a person's
confirmation sends it, through the normal API with that person's own token.

Text an attacker controls (paths, signatures, user names) never goes to the model: results hold
addresses, numbers and the controller's own words.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import IPv4Address
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from afw.api.auth import Principal, Role
from afw.container import Container
from afw.domain.common import utcnow
from afw.domain.policy import (
    CountryTarget,
    OperatingMode,
    Policy,
    PolicyIntent,
    PolicyKind,
    PolicyOrigin,
    PolicyState,
    PolicyTarget,
    RateProfile,
    SourceTarget,
)
from afw.domain.risk import RiskAssessment

ASKED_IN_CHAT = "asked in the chat"
LIVE = timedelta(minutes=2)
MAX_PROPOSALS = 10
READING = frozenset({"get_status", "look_up_address", "recent_decisions"})
WAITING = frozenset({PolicyState.PENDING_APPROVAL})

Action = Literal["slow_down", "block_from_website", "block_from_network"]
ACTIONS: dict[Action, tuple[PolicyKind, RateProfile | None]] = {
    "slow_down": (PolicyKind.RATE_LIMIT, RateProfile.STRICT),
    "block_from_website": (PolicyKind.WAF_DENY, None),
    "block_from_network": (PolicyKind.SOURCE_BLOCK, None),
}
ACTION_WORDS = {
    PolicyKind.WATCH: "watched",
    PolicyKind.RATE_LIMIT: "slowed down",
    PolicyKind.WAF_DENY: "blocked from the website",
    PolicyKind.SOURCE_BLOCK: "blocked from the network",
    PolicyKind.GEO_BLOCK: "country blocked",
    PolicyKind.LOGIN_CONTROL: "logins limited",
    PolicyKind.HTTP_CONTRACT: "page rule",
}
WHY_WORDS = {
    "behavior_ml": "unlike normal users (machine learning)",
    "behavior_stat": "unlike normal users (statistics)",
    "session": "visits unlike any user's",
    "waf": "attack patterns seen by the web firewall",
    "auth": "failed logins",
    "ids": "suspicious connections seen by the network sensor",
    "history": "restricted before",
}
Direction = Literal["from_that_country_to_us", "from_us_to_that_country", "both"]
DIRECTIONS: dict[Direction, Literal["inbound", "outbound", "both"]] = {
    "from_that_country_to_us": "inbound",
    "from_us_to_that_country": "outbound",
    "both": "both",
}


class Call(BaseModel):
    """A tool and its input, as the model asked for it. The page sends it back with what became of
    it, so that the model remembers its earlier actions as actions."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=40)
    args: dict[str, str | int] = Field(default={}, max_length=6)


class Proposal(BaseModel):
    """One action for a person to confirm. ``kind`` decides which API route the page calls."""

    kind: Literal["policy", "revoke", "approve", "reject", "mode", "attack", "stop_attack"]
    needs: Literal["operator", "admin"]
    allowed: bool  # this person's role may do it
    valid: bool = True  # the safety check would accept it
    problems: list[str] = []
    notes: list[str] = []
    body: dict[str, Any] = {}  # exactly what the API receives
    policy: dict[str, Any] | None = None  # the decision it is about
    value: str | None = None  # the mode or the scenario
    call: Call = Call(name="")


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NoArgs(_Args):
    pass


class AddressArgs(_Args):
    address: IPv4Address = Field(description="IPv4 address, exactly as the person wrote it")


class RestrictArgs(AddressArgs):
    action: Action = Field(
        description="slow_down: fewer requests per second. block_from_website: the website refuses"
        " it. block_from_network: the firewall drops everything; use this for a plain 'block'."
    )
    minutes: int = Field(default=5, ge=1, description="5 unless the person gives a time")


class CountryArgs(_Args):
    country_code: str = Field(
        pattern=r"^[A-Z]{2}$", description="ISO 3166 two-letter code, e.g. CN for China"
    )
    direction: Direction = Field(
        default="both",
        description="from_that_country_to_us: the person speaks of visitors or traffic coming from"
        " there. from_us_to_that_country: the person speaks of our machines or people reaching it."
        " both: the person names no direction",
    )
    minutes: int = Field(default=10, ge=1, description="10 unless the person gives a time")


class TargetArgs(_Args):
    target: str = Field(
        max_length=40, description="an IPv4 address, a two-letter country code, or 'all'"
    )


class DecideArgs(_Args):
    decision: Literal["approve", "reject"] = Field(
        description="reject when the person calls the address harmless or does not want it blocked"
    )
    target: str = Field(
        default="all",
        max_length=40,
        description="an IPv4 address or a country code; 'all' when the person names none",
    )


class ModeArgs(_Args):
    mode: OperatingMode = Field(
        description="monitor: the AI only watches. assisted: the AI proposes and the person"
        " approves each restriction first. auto: the AI acts alone"
    )


class AttackArgs(_Args):
    scenario: str = Field(max_length=40)


@dataclass(frozen=True)
class Tool:
    args: type[_Args]
    run: Callable[[Any], Any]
    says: str


@dataclass
class Toolbox:
    c: Container
    who: Principal
    said: str  # everything the person wrote: addresses must come from somewhere
    ordered: bool = True  # False: the person only asks, so the tools that prepare do not exist
    proposals: list[Proposal] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)  # asked for, but not prepared

    def tools(self) -> dict[str, Tool]:
        every = self._every_tool()
        return every if self.ordered else {k: t for k, t in every.items() if k in READING}

    def _every_tool(self) -> dict[str, Tool]:
        scenarios = ", ".join(self.c.cfg.demo.scenarios) if self.c.cfg.demo.enabled else "none"
        return {
            "get_status": Tool(
                NoArgs,
                self._status,
                "The situation now: mode, sensors, active addresses with their risk, restrictions"
                " in force, and decisions waiting for approval.",
            ),
            "look_up_address": Tool(
                AddressArgs,
                self._address,
                "What is known about one address: risk, the reasons, and its restrictions.",
            ),
            "recent_decisions": Tool(
                NoArgs, self._recent, "The last 10 decisions, including ended and refused ones."
            ),
            "restrict_address": Tool(
                RestrictArgs, self._restrict, "Prepare slowing down or blocking one address."
            ),
            "block_country": Tool(
                CountryArgs, self._country, "Prepare blocking traffic from or to a whole country."
            ),
            "end_restriction": Tool(
                TargetArgs,
                self._end,
                "Prepare ending a restriction early: unblock an address, a country, or 'all'.",
            ),
            "decide_waiting": Tool(
                DecideArgs,
                self._decide,
                "Prepare approving or rejecting what the firewall's AI proposed or suggested.",
            ),
            "set_mode": Tool(ModeArgs, self._mode, "Prepare changing how much the AI may do."),
            "start_test_attack": Tool(
                AttackArgs,
                self._attack,
                "Prepare one of the lab's own test attacks. It always goes to the lab's own"
                f" website; nothing else can be a target. Scenarios: {scenarios}.",
            ),
            "stop_test_attack": Tool(NoArgs, self._stop, "Prepare stopping the running attack."),
        }

    def schema(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": t.says,
                    "parameters": t.args.model_json_schema(),
                },
            }
            for name, t in self.tools().items()
        ]

    def call(self, name: str, args: Any) -> dict[str, Any]:
        """Run one tool. Whatever the model got wrong comes back as a sentence, never as a crash."""
        result = self._run(name, args)
        if name not in READING and "error" in result:
            self.missed.append(str(result["error"]))
        return result

    def _run(self, name: str, args: Any) -> dict[str, Any]:
        tool = self.tools().get(name)
        if tool is None:
            return {"error": f"there is no tool {name[:40]}"}
        before = len(self.proposals)
        try:
            checked = tool.args.model_validate(args)
            result: dict[str, Any] = tool.run(checked)
        except ValidationError as exc:
            where = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'input'}: {e['msg']}" for e in exc.errors()
            )
            return {"error": where[:300]}
        for p in self.proposals[before:]:
            p.call = Call(name=name, args=checked.model_dump(mode="json"))
        return result

    # ------------------------------------------------------------ looking up
    def _sources(self) -> list[dict[str, Any]]:
        now = utcnow()
        live = [s for s in list(self.c.controller.live.values()) if now - s.last_seen < LIVE]
        return [
            {
                "address": str(s.source_ip),
                "risk": round(s.risk.score),
                "level": str(s.risk.band),
                "requests_in_30_s": s.features.n_requests,
                "why": [WHY_WORDS[k] for k in s.risk.corroborating_categories],
            }
            for s in sorted(live, key=lambda s: -s.risk.score)[:10]
        ]

    def _status(self, _: NoArgs) -> dict[str, Any]:
        risk = self.c.cfg.risk
        return {
            "mode": str(self.c.settings_repo.get_mode()),
            "sensors_reporting": not self.c.controller.degraded(),
            "active_addresses": self._sources(),
            "restrictions_in_force": _list(self.c.policy_service.active()),
            "waiting_for_approval": _list(self._waiting()),
            "risk_scale": f"0 to 100; watched from {risk.watch:g}, slowed down from "
            f"{risk.rate_limit:g}, blocked from {risk.block:g}",
        }

    def _address(self, a: AddressArgs) -> dict[str, Any]:
        seen = self.c.analysis.recent_assessments(1, 0, a.address)
        mine = [p for p in self.c.policies_repo.recent(200) if _target(p) == str(a.address)]
        out: dict[str, Any] = {
            "address": str(a.address),
            "decisions": [_plain(p) | self._reasons(p) for p in mine[:5]],
        }
        if not seen:
            return out | {"activity": "never seen using the website"}
        last = seen[0]
        return out | {
            "last_seen": last.window_end.isoformat(timespec="seconds"),
            "risk": round(last.score),
            "level": str(last.band),
            "why_this_risk": _evidence(last),
        }

    def _reasons(self, p: Policy) -> dict[str, Any]:
        """Why this was decided then, which need not be why the risk is what it is now."""
        about = p.intent.risk_assessment_id
        then = self.c.analysis.get_assessment(about) if about else None
        return {"risk_then": round(then.score), "decided_because": _evidence(then)} if then else {}

    def _recent(self, _: NoArgs) -> dict[str, Any]:
        return {"decisions": [_plain(p) for p in self.c.policies_repo.recent(10)]}

    # ------------------------------------------------------------- preparing
    def _may(self, role: Role) -> bool:
        return self.who.role >= role

    def _add(self, p: Proposal) -> dict[str, Any]:
        if len(self.proposals) >= MAX_PROPOSALS:
            return {"error": f"at most {MAX_PROPOSALS} actions at once"}
        self.proposals.append(p)
        if not p.allowed:
            return {"prepared": False, "because": f"this needs an {p.needs} token"}
        if not p.valid:
            return {"prepared": False, "because": "; ".join(p.problems)}
        return {"prepared": True, "next": "nothing has changed yet: the person must confirm"}

    def _known(self, address: IPv4Address) -> bool:
        """A mistyped digit would restrict somebody else, so the person must have written the
        address, or the firewall must have dealt with it. That the model wrote it is not enough."""
        text = str(address)
        return (
            text in self.said.split()
            or any(s["address"] == text for s in self._sources())
            or any(_target(p) == text for p in self.c.policies_repo.recent(200))
            or any(_target(p) == text for p in [*self.c.policy_service.active(), *self._waiting()])
        )

    def _policy(
        self, kind: PolicyKind, target: PolicyTarget, minutes: int, profile: RateProfile | None
    ) -> dict[str, Any]:
        app = self.c.cfg.applications[0]
        body: dict[str, Any] = {
            "kind": kind.value,
            "app_id": app.app_id,
            "target": target.model_dump(mode="json"),
            "duration_s": minutes * 60,
            "reason": ASKED_IN_CHAT,
        }
        if profile:
            body["rate_profile"] = profile.value
        allowed = self._may(Role.OPERATOR)
        proposal = Proposal(kind="policy", needs="operator", allowed=allowed, body=body)
        if allowed:
            intent = PolicyIntent(
                kind=kind,
                app_id=app.app_id,
                service=app.service,
                target=target,
                duration_s=minutes * 60,
                rate_profile=profile,
                origin=PolicyOrigin.OPERATOR,
                requested_by=self.who.name,
                reason_codes=(ASKED_IN_CHAT,),
            )
            verdict = self.c.policy_service.simulate(intent, self.c.controller.degraded())
            proposal.valid = verdict.ok
            proposal.problems, proposal.notes = list(verdict.errors), list(verdict.notes)
            standing = self.c.policy_service.unchanged(intent)
            if standing is not None:  # the controller would change nothing, so nothing is promised
                proposal.valid, proposal.policy = False, _shown(standing)
                proposal.problems = ["to change how long it lasts, end it first and then ask again."]
        return self._add(proposal)

    def _restrict(self, a: RestrictArgs) -> dict[str, Any]:
        if not self._known(a.address):
            return {"error": f"{a.address} was not mentioned. Ask which address is meant."}
        kind, profile = ACTIONS[a.action]
        return self._policy(kind, SourceTarget(source_ip=a.address), a.minutes, profile)

    def _country(self, a: CountryArgs) -> dict[str, Any]:
        target = CountryTarget(
            country_code=a.country_code, direction=DIRECTIONS[a.direction], simulated=False
        )
        return self._policy(PolicyKind.GEO_BLOCK, target, a.minutes, None)

    def _waiting(self) -> list[Policy]:
        return list(self.c.policies_repo.in_states(WAITING))

    def _about(
        self, found: list[Policy], target: str, kind: Literal["revoke", "approve", "reject"]
    ) -> dict[str, Any]:
        want = target.strip().upper()
        hits = [p for p in found if want == "ALL" or _target(p) == want]
        if not hits:
            return {"error": f"nothing matches {target}", "there_is": _list(found)}
        room = MAX_PROPOSALS - len(self.proposals)
        if len(hits) > room:
            self.missed.append(f"{len(hits) - room} more: {MAX_PROPOSALS} is the most at once")
        results = []
        for p in hits[:room]:
            card = Proposal(
                kind=kind,
                needs="operator",
                allowed=self._may(Role.OPERATOR),
                policy=_shown(p),
                body={} if kind == "approve" else {"reason": ASKED_IN_CHAT},
            )
            if kind == "approve":
                verdict = self.c.policy_service.check_approval(p)
                card.valid, card.problems = verdict.ok, list(verdict.errors)
                card.notes = list(verdict.notes)
            results.append(self._add(card))
        return {"results": results}

    def _end(self, a: TargetArgs) -> dict[str, Any]:
        active, want = self.c.policy_service.active(), a.target.strip().upper()
        if all(_target(p) != want for p in active) and any(
            _target(p) == want for p in self._waiting()
        ):
            return self._about(self._waiting(), a.target, "reject")  # proposed, not in force yet
        return self._about(active, a.target, "revoke")

    def _decide(self, a: DecideArgs) -> dict[str, Any]:
        return self._about(self._waiting(), a.target, a.decision)

    def _admin(
        self, kind: Literal["mode", "attack", "stop_attack"], value: str | None, problem: str = ""
    ) -> dict[str, Any]:
        return self._add(
            Proposal(
                kind=kind,
                needs="admin",
                allowed=self._may(Role.ADMIN),
                valid=not problem,
                problems=[problem] if problem else [],
                body={"mode": value} if kind == "mode" else {},
                value=value,
            )
        )

    def _mode(self, a: ModeArgs) -> dict[str, Any]:
        if a.mode == self.c.settings_repo.get_mode():
            return {"error": f"the mode is already {a.mode.value}"}
        return self._admin("mode", a.mode.value)

    def _attack(self, a: AttackArgs) -> dict[str, Any]:
        demo = self.c.cfg.demo
        if not demo.enabled:
            return {"error": "test attacks are switched off in the configuration"}
        if a.scenario not in demo.scenarios:
            return {"error": "no such test attack", "there_are": list(demo.scenarios)}
        return self._admin("attack", a.scenario)

    def _stop(self, _: NoArgs) -> dict[str, Any]:
        return self._admin("stop_attack", None)


def _target(p: Policy) -> str:
    t = p.intent.target
    if isinstance(t, SourceTarget):
        return str(t.source_ip)
    return t.country_code if isinstance(t, CountryTarget) else "page rule"


def _shown(p: Policy) -> dict[str, Any]:
    """What a card shows of a decision."""
    return p.model_dump(mode="json", include={"policy_id", "intent", "expires_at", "state"})


def _evidence(ra: RiskAssessment) -> list[str]:
    return [f"{WHY_WORDS[e.category]}: +{e.points:g} points" for e in ra.evidence]


def _list(found: list[Policy]) -> list[dict[str, Any]]:
    """The newest ten: the model has room for a page, not for a hundred restrictions."""
    shown = [_plain(p) for p in sorted(found, key=lambda p: p.created_at, reverse=True)[:10]]
    return [*shown, {"and_more": len(found) - 10}] if len(found) > 10 else shown


def _plain(p: Policy) -> dict[str, Any]:
    out = {
        "target": _target(p),
        "what": ACTION_WORDS[p.kind],
        "state": p.state.value.replace("_", " "),
        "decided_by": "the firewall's AI" if p.intent.origin is PolicyOrigin.AI else "a person",
        "at": p.created_at.isoformat(timespec="seconds"),
    }
    if p.expires_at:
        out["ends_at"] = p.expires_at.isoformat(timespec="seconds")
    return out

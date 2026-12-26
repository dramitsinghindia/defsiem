"""DefSIEM detection engine: single-event rules, thresholds and ordered sequences."""
from __future__ import annotations

import logging
import threading
from collections import Counter, deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

from ..intel import IntelStore
from ..schema import Event, get_field, iso_ts, new_id, parse_ts, utcnow
from .rules import Rule, RuleError, compile_rule, field_template, load_rules  # noqa: F401  (re-exported)

__all__ = ["Engine", "Rule", "RuleError", "compile_rule", "load_rules"]

log = logging.getLogger("defsiem.engine")

_ALERT_COPY_FIELDS = ("agent", "host", "source", "destination", "user", "process", "file", "url")


def _event_time(event: Event) -> float:
    ts = parse_ts(event.get("@timestamp"))
    return (ts or utcnow()).timestamp()


class _Seq:
    __slots__ = ("step", "hits", "start", "events")

    def __init__(self, start: float) -> None:
        self.step = 0
        self.hits = 0
        self.start = start
        self.events: List[str] = []


class Engine:
    """Evaluates every enabled rule against each event and returns alerts.

    Correlation state is keyed by (rule id, group key) and bounded by the
    rule's time window, so memory is proportional to active attackers, not
    to event volume.
    """

    MAX_KEYS_PER_RULE = 100000

    def __init__(self, rules: Iterable[Rule] = (), intel: Optional[IntelStore] = None,
                 site: str = "dc") -> None:
        self.intel = intel or IntelStore()
        self.site = site
        self._lock = threading.RLock()
        self._rules: List[Rule] = []
        self._windows: Dict[Tuple[str, str], Deque[Tuple[float, str, str]]] = {}
        self._seqs: Dict[Tuple[str, str], _Seq] = {}
        self._cooldown: Dict[Tuple[str, str], float] = {}
        self._window_counts: Counter = Counter()
        self._seq_counts: Counter = Counter()
        self.stats = {"events": 0, "alerts": 0}
        self.set_rules(rules)

    # ------------------------------------------------------------------ rules
    def set_rules(self, rules: Iterable[Rule]) -> None:
        with self._lock:
            self._rules = [r for r in rules]
            ids = {r.id for r in self._rules}
            for store in (self._windows, self._seqs, self._cooldown):
                for key in [k for k in store if k[0] not in ids]:
                    del store[key]
            self._window_counts = Counter(k[0] for k in self._windows)
            self._seq_counts = Counter(k[0] for k in self._seqs)

    @property
    def rules(self) -> List[Rule]:
        with self._lock:
            return list(self._rules)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _group(event: Event, fields: List[str]) -> str:
        # Escape the delimiter so field values cannot collide across boundaries.
        return "|".join(str(get_field(event, f, "")).replace("\\", "\\\\").replace("|", "\\|")
                        for f in fields)

    def _cooling(self, key: Tuple[str, str], now: float) -> bool:
        until = self._cooldown.get(key)
        if until is None:
            return False
        if now < until:
            return True
        self._cooldown.pop(key, None)
        return False

    @staticmethod
    def _mitre(rule: Rule, event: Event) -> Dict[str, List[str]]:
        """The rule's ATT&CK mapping, or the sender's own when the rule asks for that."""
        techniques = get_field(event, "threat.technique.id") if rule.mitre_from_event else None
        if not isinstance(techniques, list) or not techniques:
            return rule.mitre
        tactics = get_field(event, "threat.tactic.id")
        return {"tactics": tactics if isinstance(tactics, list) else [], "techniques": techniques}

    def _alert(self, rule: Rule, event: Event, ctx: Dict[str, Any], correlation: Optional[dict]) -> Event:
        alert: Event = {
            "@timestamp": iso_ts(),
            "timestamp": iso_ts(),
            "id": new_id(),
            "kind": "alert",
            "site": self.site,
            "status": "new",
            "rule": {**rule.meta(), "mitre": self._mitre(rule, event),
                     "summary": field_template(rule.summary, event) if rule.summary else rule.name},
            "full_log": get_field(event, "event.original", ""),
            "event_time": event.get("@timestamp"),
            "data": event,
        }
        for key in _ALERT_COPY_FIELDS:
            if key in event:
                alert[key] = event[key]
        if ctx.get("indicators"):
            alert["threat"] = {"indicator": ctx["indicators"]}
        if correlation:
            alert["correlation"] = correlation
        return alert

    # --------------------------------------------------------------- evaluate
    def process(self, event: Event) -> List[Event]:
        alerts: List[Event] = []
        now = _event_time(event)
        eid = str(get_field(event, "event.id", ""))
        with self._lock:
            self.stats["events"] += 1
            for rule in self._rules:
                if not rule.enabled:
                    continue
                try:
                    alert = self._evaluate(rule, event, now, eid)
                except Exception:  # a broken rule must never stop the pipeline
                    log.exception("rule %s failed on event %s", rule.id, eid)
                    continue
                if alert:
                    alerts.append(alert)
            self.stats["alerts"] += len(alerts)
        return alerts

    def _evaluate(self, rule: Rule, event: Event, now: float, eid: str) -> Optional[Event]:
        ctx: Dict[str, Any] = {}
        if rule.sequence:
            return self._sequence(rule, event, now, eid, ctx)
        assert rule.matcher is not None
        if not rule.matcher(event, ctx):
            return None
        if rule.threshold:
            return self._threshold(rule, event, now, eid, ctx)
        key = (rule.id, self._group(event, rule.suppress_by))
        if rule.suppress:
            if self._cooling(key, now):
                return None
            self._cooldown[key] = now + rule.suppress
        return self._alert(rule, event, ctx, None)

    def _threshold(self, rule: Rule, event: Event, now: float, eid: str, ctx: Dict[str, Any]) -> Optional[Event]:
        th = rule.threshold or {}
        group = self._group(event, th["group_by"])
        key = (rule.id, group)
        if self._cooling(key, now):
            return None
        win = self._windows.get(key)
        if win is None:
            if self._window_counts[rule.id] >= self.MAX_KEYS_PER_RULE:
                return None
            win = self._windows[key] = deque()
            self._window_counts[rule.id] += 1
        distinct = th.get("distinct")
        win.append((now, eid, str(get_field(event, distinct, "")) if distinct else ""))
        while win and now - win[0][0] > th["within"]:
            win.popleft()
        values = {v for _, _, v in win if v} if distinct else None
        observed = len(values) if values is not None else len(win)
        if observed < th["count"]:
            return None
        ids = [e for _, e, _ in win]
        first = win[0][0]
        del self._windows[key]
        self._window_counts[rule.id] -= 1
        if rule.suppress:
            self._cooldown[key] = now + rule.suppress
        corr = {"type": "threshold", "group": group, "count": len(ids), "window_seconds": th["within"],
                "span_seconds": round(now - first, 3), "event_ids": ids[-50:]}
        if values is not None:
            corr["distinct_field"] = distinct
            corr["distinct_values"] = sorted(values)[:50]
            corr["distinct_count"] = len(values)
        return self._alert(rule, event, ctx, corr)

    def _sequence(self, rule: Rule, event: Event, now: float, eid: str, ctx: Dict[str, Any]) -> Optional[Event]:
        seq = rule.sequence or {}
        group = self._group(event, seq["by"])
        key = (rule.id, group)
        if self._cooling(key, now):
            return None
        state = self._seqs.get(key)
        if state is not None and now - state.start > seq["within"]:
            del self._seqs[key]
            self._seq_counts[rule.id] -= 1
            state = None
        if state is not None:
            step = rule.steps[state.step]
            if step.matcher(event, ctx):
                state.hits += 1
                state.events.append(eid)
                if state.hits >= step.count:
                    state.step += 1
                    state.hits = 0
                    if state.step == len(rule.steps):
                        del self._seqs[key]
                        self._seq_counts[rule.id] -= 1
                        if rule.suppress:
                            self._cooldown[key] = now + rule.suppress
                        return self._alert(rule, event, ctx, {
                            "type": "sequence", "group": group, "steps": len(rule.steps),
                            "span_seconds": round(now - state.start, 3), "event_ids": state.events[-50:]})
                return None
            # an event matching step 0 while waiting for a later step keeps the chain alive
            if state.step > 0 and rule.steps[0].matcher(event, {}):
                state.events.append(eid)
            return None
        if rule.steps[0].matcher(event, ctx):
            if self._seq_counts[rule.id] >= self.MAX_KEYS_PER_RULE:
                return None
            state = _Seq(now)
            state.hits = 1
            state.events.append(eid)
            if state.hits >= rule.steps[0].count:
                state.step, state.hits = 1, 0
            self._seqs[key] = state
            self._seq_counts[rule.id] += 1
        return None

    def expire(self, now: Optional[float] = None) -> None:
        """Drop correlation state older than its window (call periodically)."""
        now = now if now is not None else utcnow().timestamp()
        with self._lock:
            by_id = {r.id: r for r in self._rules}
            for key in list(self._windows):
                r = by_id.get(key[0])
                win = self._windows[key]
                if not r or not r.threshold or not win or now - win[-1][0] > r.threshold["within"]:
                    del self._windows[key]
                    self._window_counts[key[0]] -= 1
                    if self._window_counts[key[0]] <= 0:
                        del self._window_counts[key[0]]
            for key in list(self._seqs):
                r = by_id.get(key[0])
                if not r or not r.sequence or now - self._seqs[key].start > r.sequence["within"]:
                    del self._seqs[key]
                    self._seq_counts[key[0]] -= 1
                    if self._seq_counts[key[0]] <= 0:
                        del self._seq_counts[key[0]]
            for key in [k for k, until in self._cooldown.items() if until < now]:
                del self._cooldown[key]

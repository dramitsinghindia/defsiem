"""Rule loading, validation and compilation.

Rule format (YAML, one rule per document or a list of rules)::

    id: DS-SSH-0002
    name: SSH brute force
    description: Many failed SSH logins from one source
    level: 10                         # 0-15 -> severity info/low/medium/high/critical
    mitre: {tactics: [TA0006], techniques: [T1110.001]}
    groups: [authentication, sshd]
    summary: "SSH brute force from {source.ip}"
    match:                            # condition tree: all / any / not / leaf
      all:
        - {field: event.module, equals: sshd}
        - {field: event.action, in: [password_failed, invalid_user]}
    threshold: {count: 8, within: 2m, group_by: [source.ip], suppress: 10m}
    mitre_from_event: true            # optional: use the event's threat.technique.id when it has one
    # add `distinct: user.name` to count unique values instead of events

Correlation alternatives to ``threshold``::

    sequence:
      within: 10m
      by: [source.ip]
      steps:
        - {count: 5, match: {...}}
        - {match: {...}}
"""
from __future__ import annotations

import ipaddress
import math
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

import yaml

from ..intel import IntelStore
from ..schema import Event, get_field, has_field, severity_for_level

Matcher = Callable[[Event, dict], bool]

LEAF_OPS = {"equals", "not_equals", "in", "contains", "startswith", "endswith", "regex", "cidr",
            "gt", "gte", "lt", "lte", "exists", "ioc"}
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
_DUR_RE = re.compile(r"^(\d+)(s|m|h|d)$")
_MAX_CONDITION_DEPTH = 64


class RuleError(ValueError):
    pass


def parse_duration(value: Any) -> float:
    if isinstance(value, bool):
        raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 1h, 1d)")
    if isinstance(value, (int, float)):
        try:
            seconds = float(value)
        except OverflowError as exc:
            raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 1h, 1d)") from exc
        if not math.isfinite(seconds) or seconds < 0:
            raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 1h, 1d)")
        return seconds
    m = _DUR_RE.match(str(value).strip())
    if not m:
        raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 1h, 1d)")
    try:
        count = int(m.group(1))
    except ValueError as exc:
        raise RuleError(f"invalid duration {value!r} (use e.g. 30s, 5m, 1h, 1d)") from exc
    return count * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def _keys(values: Iterable[Any]) -> List[str]:
    return sorted(str(k) for k in values)


def _values(event: Event, path: str) -> List[Any]:
    val = get_field(event, path)
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _num(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError, OverflowError):
        return None


def compile_condition(node: Any, intel: IntelStore, where: str = "match", depth: int = 0) -> Matcher:
    if depth > _MAX_CONDITION_DEPTH:
        raise RuleError(f"{where}: condition nested too deeply (max {_MAX_CONDITION_DEPTH})")
    if not isinstance(node, dict) or not node:
        raise RuleError(f"{where}: condition must be a non-empty mapping")
    if "all" in node or "any" in node:
        if "all" in node and "any" in node:
            raise RuleError(f"{where}: use either 'all' or 'any', not both")
        key = "all" if "all" in node else "any"
        extra = set(node) - {key}
        if extra:
            raise RuleError(f"{where}.{key}: unexpected keys {_keys(extra)}")
        subs = [compile_condition(n, intel, f"{where}.{key}[{i}]", depth + 1)
                for i, n in enumerate(_as_list(node[key]))]
        if not subs:
            raise RuleError(f"{where}.{key}: empty list")
        if key == "all":
            return lambda ev, ctx: all(s(ev, ctx) for s in subs)
        return lambda ev, ctx: any(s(ev, ctx) for s in subs)
    if "not" in node:
        extra = set(node) - {"not"}
        if extra:
            raise RuleError(f"{where}.not: unexpected keys {_keys(extra)}")
        sub = compile_condition(node["not"], intel, f"{where}.not", depth + 1)
        return lambda ev, ctx: not sub(ev, ctx)

    path = node.get("field")
    ops = [k for k in node if k in LEAF_OPS]
    unknown = set(node) - LEAF_OPS - {"field", "nocase"}
    if not isinstance(path, str) or not path or len(ops) != 1 or unknown:
        raise RuleError(f"{where}: leaf needs 'field' and exactly one operator of {sorted(LEAF_OPS)}"
                        + (f" (unknown keys: {_keys(unknown)})" if unknown else ""))
    op, arg = ops[0], node[ops[0]]
    if "nocase" in node and not isinstance(node["nocase"], bool):
        raise RuleError(f"{where}: 'nocase' must be true or false")
    nocase = bool(node.get("nocase", False))

    def norm(v: Any) -> Any:
        return v.lower() if nocase and isinstance(v, str) else v

    if op == "exists":
        if not isinstance(arg, bool):
            raise RuleError(f"{where}: exists expects true or false")
        want = arg
        return lambda ev, ctx: has_field(ev, path) == want
    if op in ("equals", "not_equals"):
        target = norm(arg)
        positive = op == "equals"
        def _eq(ev, ctx):
            hit = any(norm(v) == target or (not isinstance(v, str) and str(v) == str(target))
                      for v in _values(ev, path))
            return hit if positive else not hit
        return _eq
    if op == "in":
        values = _as_list(arg)
        if not values:
            raise RuleError(f"{where}: in needs at least one value")
        try:
            targets = {norm(a) if isinstance(a, str) else a for a in values}
        except TypeError as exc:
            raise RuleError(f"{where}: in values must be scalars") from exc
        str_targets = {str(t) for t in targets}
        return lambda ev, ctx: any(norm(v) in targets or str(v) in str_targets for v in _values(ev, path))
    if op in ("contains", "startswith", "endswith"):
        needles = [norm(str(a)) for a in _as_list(arg)]
        fn = {"contains": lambda h, n: n in h, "startswith": str.startswith, "endswith": str.endswith}[op]
        return lambda ev, ctx: any(fn(norm(str(v)), n) for v in _values(ev, path) for n in needles)
    if op == "regex":
        try:
            rxs = [re.compile(str(a), re.I if nocase else 0) for a in _as_list(arg)]
        except (re.error, OverflowError, RecursionError) as exc:
            raise RuleError(f"{where}: bad regex: {exc}") from exc
        return lambda ev, ctx: any(rx.search(str(v)) for v in _values(ev, path) for rx in rxs)
    if op == "cidr":
        try:
            nets = [ipaddress.ip_network(str(a), strict=False) for a in _as_list(arg)]
        except ValueError as exc:
            raise RuleError(f"{where}: bad cidr: {exc}") from exc
        def _cidr(ev, ctx):
            for v in _values(ev, path):
                try:
                    addr = ipaddress.ip_address(str(v))
                except ValueError:
                    continue
                if any(addr.version == n.version and addr in n for n in nets):
                    return True
            return False
        return _cidr
    if op in ("gt", "gte", "lt", "lte"):
        bound = _num(arg)
        if bound is None or not math.isfinite(bound):
            raise RuleError(f"{where}: {op} needs a number")
        cmp = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}[op]
        return lambda ev, ctx: any((n := _num(v)) is not None and cmp(n, bound) for v in _values(ev, path))
    if op == "ioc":
        ioc_type = str(arg)
        if ioc_type not in ("ip", "domain", "hash", "url"):
            raise RuleError(f"{where}: ioc type must be ip, domain, hash or url")
        def _ioc(ev, ctx):
            for v in _values(ev, path):
                hit = intel.lookup(ioc_type, v)
                if hit:
                    ctx.setdefault("indicators", []).append(dict(hit, matched_field=path))
                    return True
            return False
        return _ioc
    raise RuleError(f"{where}: unsupported operator {op}")


@dataclass
class Step:
    matcher: Matcher
    count: int = 1


@dataclass
class Rule:
    id: str
    name: str
    level: int
    description: str = ""
    summary: str = ""
    groups: List[str] = field(default_factory=list)
    mitre: Dict[str, List[str]] = field(default_factory=dict)
    mitre_from_event: bool = False
    matcher: Optional[Matcher] = None
    threshold: Optional[Dict[str, Any]] = None
    sequence: Optional[Dict[str, Any]] = None
    steps: List[Step] = field(default_factory=list)
    suppress: float = 0.0
    suppress_by: List[str] = field(default_factory=list)
    enabled: bool = True
    source: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return severity_for_level(self.level)

    @property
    def kind(self) -> str:
        return "sequence" if self.sequence else "threshold" if self.threshold else "single"

    def meta(self) -> Dict[str, Any]:
        return {"id": self.id, "name": self.name, "description": self.description, "level": self.level,
                "severity": self.severity, "groups": self.groups, "mitre": self.mitre,
                "kind": self.kind, "enabled": self.enabled, "source": self.source}


def _require_int(value: Any, where: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise RuleError(f"{where} must be an integer")
    if isinstance(value, str):
        text = value.strip()
        if not re.fullmatch(r"[+-]?[0-9]+", text):
            raise RuleError(f"{where} must be an integer")
        try:
            parsed = int(text)
        except ValueError as exc:
            raise RuleError(f"{where} must be an integer") from exc
    else:
        parsed = value
    if parsed < minimum:
        raise RuleError(f"{where} must be >= {minimum}")
    return parsed


def compile_rule(doc: Dict[str, Any], intel: IntelStore, source: str = "") -> Rule:
    try:
        return _compile_rule(doc, intel, source)
    except RecursionError as exc:
        raise RuleError(f"{source}: rule is nested too deeply") from exc


def _compile_rule(doc: Dict[str, Any], intel: IntelStore, source: str = "") -> Rule:
    if not isinstance(doc, dict):
        raise RuleError(f"{source}: rule must be a mapping")
    rid = str(doc.get("id", ""))
    where = f"{source}:{rid or '?'}"
    if not _ID_RE.match(rid):
        raise RuleError(f"{where}: 'id' must match {_ID_RE.pattern}")
    known = {"id", "name", "description", "level", "summary", "groups", "mitre", "match", "threshold",
             "sequence", "suppress", "suppress_by", "enabled", "mitre_from_event", "references", "author", "falsepositives"}
    unknown = set(doc) - known
    if unknown:
        raise RuleError(f"{where}: unknown keys {_keys(unknown)}")
    level = _require_int(doc.get("level", 5), f"{where}: level", 0)
    if not 0 <= level <= 15:
        raise RuleError(f"{where}: level must be 0-15")
    if "threshold" in doc and "sequence" in doc:
        raise RuleError(f"{where}: use either threshold or sequence, not both")
    mitre = doc.get("mitre") or {}
    if not isinstance(mitre, dict):
        raise RuleError(f"{where}: mitre must be a mapping with tactics/techniques")
    extra = set(mitre) - {"tactics", "techniques"}
    if extra:
        raise RuleError(f"{where}: unknown mitre keys {_keys(extra)}")
    rule = Rule(id=rid, name=str(doc.get("name") or rid), level=level,
                description=str(doc.get("description", "")), summary=str(doc.get("summary", "")),
                groups=[str(g) for g in _as_list(doc.get("groups") or [])],
                mitre={"tactics": [str(t) for t in _as_list(mitre.get("tactics") or [])],
                       "techniques": [str(t) for t in _as_list(mitre.get("techniques") or [])]},
                suppress=parse_duration(doc["suppress"]) if doc.get("suppress") else 0.0,
                suppress_by=[str(f) for f in _as_list(doc.get("suppress_by") or [])],
                enabled=bool(doc.get("enabled", True)), source=source, raw=doc,
                mitre_from_event=doc.get("mitre_from_event") is True)
    if "sequence" in doc:
        seq = doc["sequence"] or {}
        if not isinstance(seq, dict):
            raise RuleError(f"{where}: sequence must be a mapping")
        extra = set(seq) - {"within", "by", "steps"}
        if extra:
            raise RuleError(f"{where}: unknown sequence keys {_keys(extra)}")
        steps = seq.get("steps") or []
        if not isinstance(steps, list) or len(steps) < 2:
            raise RuleError(f"{where}: sequence needs at least 2 steps")
        rule.sequence = {"within": parse_duration(seq.get("within", "5m")),
                         "by": [str(b) for b in _as_list(seq.get("by") or [])]}
        for i, st in enumerate(steps):
            if not isinstance(st, dict) or "match" not in st:
                raise RuleError(f"{where}: sequence.steps[{i}] needs 'match'")
            extra = set(st) - {"match", "count"}
            if extra:
                raise RuleError(f"{where}: sequence.steps[{i}] has unknown keys {_keys(extra)}")
            rule.steps.append(Step(compile_condition(st["match"], intel, f"{where}.steps[{i}]"),
                                   _require_int(st.get("count", 1), f"{where}.steps[{i}].count", 1)))
    else:
        if "match" not in doc:
            raise RuleError(f"{where}: 'match' is required")
        rule.matcher = compile_condition(doc["match"], intel, f"{where}.match")
    if "threshold" in doc:
        th = doc["threshold"] or {}
        if not isinstance(th, dict):
            raise RuleError(f"{where}: threshold must be a mapping")
        extra = set(th) - {"count", "within", "group_by", "distinct", "suppress"}
        if extra:
            raise RuleError(f"{where}: unknown threshold keys {_keys(extra)}")
        count = _require_int(th.get("count", 0), f"{where}: threshold.count", 2)
        rule.threshold = {"count": count, "within": parse_duration(th.get("within", "1m")),
                          "group_by": [str(g) for g in _as_list(th.get("group_by") or [])],
                          "distinct": str(th["distinct"]) if th.get("distinct") else None}
        if th.get("suppress"):
            rule.suppress = parse_duration(th["suppress"])
    return rule


def load_documents(path: str) -> Iterable[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if doc is None:
                    continue
                for item in _as_list(doc):
                    yield item
    except yaml.YAMLError as exc:
        raise RuleError(f"{path}: invalid YAML: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise RuleError(f"{path}: not valid UTF-8: {exc}") from exc
    except RecursionError as exc:
        raise RuleError(f"{path}: rule YAML is nested too deeply") from exc


def load_rules(paths: Iterable[str], intel: IntelStore) -> List[Rule]:
    """Load every *.yml/*.yaml under the given files/directories. Later ids override earlier ones."""
    by_id: Dict[str, Rule] = {}
    for base in paths:
        files: List[str] = []
        if os.path.isdir(base):
            for root, _dirs, names in os.walk(base):
                files.extend(os.path.join(root, n) for n in sorted(names) if n.endswith((".yml", ".yaml")))
        elif os.path.isfile(base):
            files.append(base)
        for path in sorted(files):
            for doc in load_documents(path):
                rule = compile_rule(doc, intel, os.path.basename(path))
                by_id[rule.id] = rule
    return list(by_id.values())


def field_template(template: str, event: Event) -> str:
    def repl(m: "re.Match") -> str:
        val = get_field(event, m.group(1))
        return "-" if val is None or val == "" else str(val)
    return re.sub(r"\{([A-Za-z0-9_.@-]+)\}", repl, template)

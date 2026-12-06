"""As-of and observed-window history reads with explicit time semantics (E13-15, UAD-E13-WP15-T01, #974).

Contract: docs/architecture/contracts/e13-15-history-as-of.md. Stdlib only, Python 3.12+.
Builds on, unchanged:
  - #1021 observation history (database/history/records/history_records.sql): valid time
    is ``observed_at`` (NULL when the source gave none, never filled in), transaction
    time is ``ingested_at``; history is append-only; a correction is a new revision; the
    stable order is (observed_at, ingested_at, source_id, source_record_id, attribute,
    revision). ``user_data.observation_history_as_of(tenant, device, valid_at, known_at)``
    is the production backing of the record selection below.
  - E13-01 (services/api/architecture/contracts/): private plane, request context,
    ``boundaries.authorize`` on ``GET /api/v1/tenants/{tenant_id}/observations``, RFC 9457
    problem documents.

Time semantics:
  - Every input instant must carry an explicit UTC offset (``Z`` or ``+hh:mm``); a naive
    timestamp or a zone name is refused. Instants are compared in UTC and every output
    instant is UTC with ``Z``.
  - ``valid_at``: the instant whose state is reconstructed (observed time).
  - ``known_at``: the transaction time the reconstruction uses: only evidence ingested
    at or before it counts. Default: ``known_at = valid_at``, what was known at that
    time. Late ingestion therefore never changes a default reconstruction.
  - Evidence ingested after ``known_at`` that would bear on the answer (observed by
    ``valid_at``, or a later revision of a known source record, even one that moves the
    observed time away) is never applied silently: it is listed in ``later_evidence``
    with its observed and ingested times.
  - With a later ``known_at``, any attribute whose answer differs from the one known at
    ``valid_at`` is marked ``changed_since_valid_at`` and carries both answers with their
    evidence timestamps, plus ``changed_by``: the late records that caused the change. A
    retraction can leave ``current`` null. Every value shows ``observed_at`` and
    ``ingested_at``, and ``late`` when it was ingested after ``valid_at``.
  - Records disagreeing at the same observed instant are listed in
    ``same_instant_disagreement``; the #1021 stable order picks ``current``.
  - A window is ``[start, end)`` in UTC; a record is late for a window when it was
    ingested at or after ``end``. Every known revision observed in the window is
    returned with ``is_current`` and ``superseded_by``, so a corrected row never vanishes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]    # services/api/history/as-of -> repo root
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, boundaries, request_context  # noqa: E402

CONTRACT_VERSION = "1.0.0"
ROUTE = "/api/v1/tenants/{tenant_id}/observations"
MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
MAX_WINDOW = timedelta(days=366)     # provisional, not measured
MAX_WINDOW_ROWS = 1000               # provisional, not measured
_INSTANT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$")


class TimeRejected(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def parse_instant(value, name) -> datetime:
    """An explicit-offset ISO-8601 instant, in UTC. Naive values and zone names are refused."""
    if not isinstance(value, str) or not _INSTANT.fullmatch(value):
        raise TimeRejected(f"{name}_not_explicit_offset")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise TimeRejected(f"{name}_invalid") from None        # for example 2026-02-30 or +25:00
    try:
        moment = moment.astimezone(timezone.utc)
    except OverflowError:
        raise TimeRejected(f"{name}_out_of_range") from None   # converts past year 9999
    if not MIN_INSTANT <= moment <= MAX_INSTANT:
        raise TimeRejected(f"{name}_out_of_range")
    return moment


def utc(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    text = moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return text.replace(".000000Z", "Z")


@dataclass(frozen=True)
class Record:
    """One #1021 observation_history row (the fields this API reads)."""
    tenant_id: str
    history_id: str
    device_id: str
    attribute: str
    source_id: str
    source_record_id: str
    revision: int
    observed_at: datetime | None
    ingested_at: datetime
    value: object

    @classmethod
    def from_dict(cls, row):
        return cls(row["tenant_id"], row["history_id"], row["device_id"], row["attribute"], row["source_id"],
                   row["source_record_id"], row["revision"],
                   None if row["observed_at"] is None else parse_instant(row["observed_at"], "observed_at"),
                   parse_instant(row["ingested_at"], "ingested_at"), row["value"])

    def order_key(self):
        """#1021 stable order (observed_at NULLS LAST)."""
        return (self.observed_at is None, self.observed_at or MAX_INSTANT, self.ingested_at, self.source_id,
                self.source_record_id, self.attribute, self.revision)

    def evidence(self, valid_at=None):
        out = {"history_id": self.history_id, "value": self.value, "observed_at": utc(self.observed_at),
               "ingested_at": utc(self.ingested_at), "source_id": self.source_id,
               "source_record_id": self.source_record_id, "revision": self.revision}
        if valid_at is not None:
            out["late"] = self.ingested_at > valid_at
        return out


def known_records(records, known_at):
    """#1021 selection: per (source, record, attribute), the latest revision ingested by known_at."""
    latest = {}
    for record in records:
        if record.ingested_at > known_at:
            continue
        key = (record.source_id, record.source_record_id, record.attribute)
        if key not in latest or record.revision > latest[key].revision:
            latest[key] = record
    return list(latest.values())


def bearing(records, valid_at, after, until=None):
    """Evidence ingested in (after, until] that bears on the state at valid_at: observed by
    valid_at, or a later revision of a source record already known at ``after`` (a
    correction may move or retract a value, whatever its new observed time)."""
    known_keys = {(r.source_id, r.source_record_id, r.attribute) for r in known_records(records, after)}
    return sorted((r for r in records if r.ingested_at > after and (until is None or r.ingested_at <= until)
                   and ((r.observed_at is not None and r.observed_at <= valid_at)
                        or (r.source_id, r.source_record_id, r.attribute) in known_keys)), key=Record.order_key)


def reconstruct(records, valid_at, known_at):
    """Per attribute, the record last in the stable order among those observed by valid_at
    (an unknown observed time is never assumed to be before valid_at)."""
    state = {}
    for record in sorted((r for r in known_records(records, known_at)
                          if r.observed_at is not None and r.observed_at <= valid_at), key=Record.order_key):
        state[record.attribute] = record
    return state


@dataclass(frozen=True)
class HistoryResponse:
    http_status: int
    headers: dict
    document: dict


def _problem(request_id, code, reason=None):
    spec = api_errors.ERROR_CATALOG[code]
    document = api_errors.build_problem_document(
        request_id=request_id, code=code, detail=None if reason is None else f"Request refused: {reason.replace('_', ' ')}.",
        details={"reason": reason} if reason else None)
    return HistoryResponse(spec.http_status, {"X-Request-Id": request_id, "Content-Type": api_errors.PROBLEM_MEDIA_TYPE},
                           document)


class HistoryReader:
    """Reference reads over #1021 rows. ``clock`` is the server clock (UTC datetime)."""

    def __init__(self, rows, devices, clock):
        self.records = [Record.from_dict(r) for r in rows]
        self.devices = devices          # device_id -> tenant_id
        self.clock = clock

    def _authorize(self, context, principal_kind, scopes, principal_tenant_id, device_id):
        if context.plane is not request_context.Plane.PRIVATE_USER_DEVICE:
            return _problem(context.request_id, "UAD_AUTH_TENANT_MISMATCH"), None
        decision = boundaries.authorize(principal_kind=principal_kind, scopes=frozenset(scopes), method="GET",
                                        path=ROUTE.format(tenant_id=context.tenant_id),
                                        principal_tenant_id=principal_tenant_id, context_tenant_id=context.tenant_id)
        if not decision.allowed:
            return _problem(context.request_id, decision.code or "UAD_AUTH_FORBIDDEN"), None
        if self.devices.get(device_id) != context.tenant_id:      # foreign and unknown look the same
            return _problem(context.request_id, "UAD_RESOURCE_NOT_FOUND"), None
        rows = [r for r in self.records if r.tenant_id == context.tenant_id and r.device_id == device_id]
        return None, rows

    def _times(self, **named):
        now = self.clock()
        parsed = {}
        for name, value in named.items():
            if value is None:
                continue
            parsed[name] = parse_instant(value, name)
            if parsed[name] > now:
                raise TimeRejected(f"{name}_in_future")
        return parsed

    def as_of(self, *, context, principal_kind, scopes, principal_tenant_id, device_id, valid_at, known_at=None,
              attribute=None):
        problem, rows = self._authorize(context, principal_kind, scopes, principal_tenant_id, device_id)
        if problem:
            return problem
        try:
            times = self._times(valid_at=valid_at, known_at=known_at)
        except TimeRejected as rejected:
            return _problem(context.request_id, "UAD_REQ_INVALID_FORMAT", rejected.reason)
        if "valid_at" not in times:
            return _problem(context.request_id, "UAD_REQ_INVALID_FORMAT", "valid_at_required")
        valid, known = times["valid_at"], times.get("known_at", times["valid_at"])
        if attribute is not None:
            rows = [r for r in rows if r.attribute == attribute]
        now_state, then_state = reconstruct(rows, valid, known), reconstruct(rows, valid, valid)
        known_now = known_records(rows, known)
        attributes = []
        for name in sorted(set(now_state) | set(then_state)):
            current = now_state.get(name)
            entry = {"attribute": name, "current": current.evidence(valid) if current else None}
            # #1021 stable order decides between records observed at the same instant; a
            # disagreement there is shown, never settled silently (#903 owns the current view).
            entry["same_instant_disagreement"] = [] if current is None else [
                r.evidence(valid) for r in sorted(known_now, key=Record.order_key)
                if r.attribute == name and r.observed_at == current.observed_at and r.history_id != current.history_id
                and r.value != current.value]
            then = then_state.get(name)
            if known > valid and (then is None or current is None or then.history_id != current.history_id):
                entry["changed_since_valid_at"] = True
                entry["known_at_valid_at"] = then.evidence(valid) if then else None
                entry["changed_by"] = [r.evidence(valid) for r in bearing(rows, valid, valid, known) if r.attribute == name]
            else:
                entry["changed_since_valid_at"] = False
            attributes.append(entry)
        later = [r.evidence(valid) for r in bearing(rows, valid, known)]
        document = {"contract_version": CONTRACT_VERSION, "device_id": device_id, "valid_at": utc(valid),
                    "known_at": utc(known), "known_at_defaulted": known_at is None, "attributes": attributes,
                    "later_evidence": later, "unknown_observed_time": sum(1 for r in known_records(rows, known)
                                                                          if r.observed_at is None)}
        return HistoryResponse(200, {"X-Request-Id": context.request_id, "Content-Type": "application/json"}, document)

    def observed_window(self, *, context, principal_kind, scopes, principal_tenant_id, device_id, start, end,
                        known_at=None):
        problem, rows = self._authorize(context, principal_kind, scopes, principal_tenant_id, device_id)
        if problem:
            return problem
        try:
            times = self._times(start=start, end=end, known_at=known_at)
            if "start" not in times or "end" not in times:
                raise TimeRejected("window_required")
            if not times["start"] < times["end"]:
                raise TimeRejected("window_empty_or_reversed")
            if times["end"] - times["start"] > MAX_WINDOW:
                raise TimeRejected("window_too_long")
        except TimeRejected as rejected:
            return _problem(context.request_id, "UAD_REQ_INVALID_FORMAT", rejected.reason)
        lo, hi = times["start"], times["end"]
        known = times.get("known_at", self.clock())
        # Like #1021's observation_history_ordered view: every revision known by known_at that was
        # observed in the window, with is_current; a row superseded by a correction that moved
        # elsewhere stays visible, marked, instead of vanishing.
        latest = {(r.source_id, r.source_record_id, r.attribute): r for r in known_records(rows, known)}
        selected = sorted((r for r in rows if r.ingested_at <= known and r.observed_at is not None
                           and lo <= r.observed_at < hi), key=Record.order_key)
        items = []
        for r in selected:
            newest = latest[(r.source_id, r.source_record_id, r.attribute)]
            items.append(dict(r.evidence(), attribute=r.attribute, late_for_window=r.ingested_at >= hi,
                              is_current=newest.history_id == r.history_id,
                              superseded_by=None if newest.history_id == r.history_id else newest.evidence()))
        document = {"contract_version": CONTRACT_VERSION, "device_id": device_id, "window": {"start": utc(lo), "end": utc(hi)},
                    "known_at": utc(known), "known_at_defaulted": known_at is None, "count": len(items),
                    "truncated": len(items) > MAX_WINDOW_ROWS, "items": items[:MAX_WINDOW_ROWS]}
        return HistoryResponse(200, {"X-Request-Id": context.request_id, "Content-Type": "application/json"}, document)


def load_fixture(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def reader_from_fixture(fixture: dict) -> HistoryReader:
    now = parse_instant(fixture["server_now"], "server_now")
    return HistoryReader(fixture["history"], {d["device_id"]: d["tenant_id"] for d in fixture["devices"]}, lambda: now)

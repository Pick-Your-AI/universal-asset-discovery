"""Device UUID generation (UAD-E07-WP06-T01, #500). Standard library only, Python 3.12+.

* Bits come only from the OS cryptographic random source (``secrets.token_bytes``). Tests
  inject a fake source to force collisions; the provenance record says which source was used.
* Version 4 by default. Version 7 is available for index locality; its first 48 bits are the
  generation time in milliseconds (RFC 9562), which tells when a UUID was made but nothing about
  the device. No version 3 or 5 (name-based) UUIDs are ever made.
* Only ``tenant_id``, ``request_id`` and ``replaces`` are read from an enrollment request. Serial
  numbers, MAC addresses, SMBIOS data, host names and owners in the request are ignored, so
  they can never end up in the UUID.
* An authorized retry of the same request in the same tenant returns the same UUID and leaves
  its provenance unchanged.
* A candidate already issued (in any tenant) is a collision: it is discarded and a new one
  drawn, at most ``max_attempts`` times; then issuance fails explicitly and nothing is assigned.
* A replacement device gets a new UUID whose record names the one it ``replaces``. Earlier
  records are never edited and an issued UUID is never issued again.

The canonical device registry (#243, ``packages/uad_identity``) can use ``DeviceUuidIssuer.factory``
as its ``uuid_factory``.
"""
from __future__ import annotations

import json
import secrets
import time
import uuid
from pathlib import Path
from typing import Callable

READ_FIELDS = ("tenant_id", "request_id", "replaces")


class UuidIssueError(Exception):
    pass


class CollisionLimit(UuidIssueError):
    pass


def uuid4_from(random_bytes: bytes) -> str:
    if len(random_bytes) != 16:
        raise UuidIssueError("version 4 needs 16 random bytes")
    b = bytearray(random_bytes)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))


def uuid7_from(random_bytes: bytes, unix_ms: int) -> str:
    if len(random_bytes) != 10:
        raise UuidIssueError("version 7 needs 10 random bytes")
    b = bytearray(unix_ms.to_bytes(6, "big") + random_bytes)
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))


class DeviceUuidIssuer:
    def __init__(self, version: int = 4, max_attempts: int = 4,
                 random_source: Callable[[int], bytes] | None = None, clock_ms: Callable[[], int] | None = None):
        if version not in (4, 7):
            raise UuidIssueError("only version 4 and 7 UUIDs are generated")
        self.version = version
        self.max_attempts = max_attempts
        self._random = random_source or secrets.token_bytes
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self.generator = "os_csprng" if random_source is None else "injected_test_source"
        self.records: dict[str, dict] = {}
        self._issued: set[str] = set()
        self._requests: dict[tuple[str, str], str] = {}

    def _candidate(self) -> str:
        if self.version == 4:
            return uuid4_from(self._random(16))
        return uuid7_from(self._random(10), self._clock_ms())

    def factory(self) -> str:
        """Bare generator for the device registry (#243); collisions are handled by the caller."""
        return self._candidate()

    def issue(self, request: dict, at: str) -> dict:
        tenant_id, request_id, replaces = (request.get(k) for k in READ_FIELDS)
        if not tenant_id or not request_id:
            raise UuidIssueError("tenant_id and request_id are required")
        existing = self._requests.get((tenant_id, request_id))
        if existing is not None:
            return dict(self.records[existing])
        if replaces is not None:
            old = self.records.get(replaces)
            if old is None or old["tenant_id"] != tenant_id:
                raise UuidIssueError("replaces must name a UUID issued in this tenant")
            if any(r["replaces"] == replaces for r in self.records.values()):
                raise UuidIssueError("that UUID has already been replaced")
        rejected = 0
        for attempt in range(1, self.max_attempts + 1):
            candidate = self._candidate()
            if candidate in self._issued:
                rejected += 1
                continue
            record = {"device_uuid": candidate, "tenant_id": tenant_id, "request_id": request_id,
                      "uuid_version": self.version, "generator": self.generator, "generated_at": at,
                      "attempts": attempt, "rejected_collisions": rejected, "replaces": replaces}
            self._issued.add(candidate)
            self.records[candidate] = record
            self._requests[(tenant_id, request_id)] = candidate
            return dict(record)
        raise CollisionLimit(f"{rejected} collisions in {self.max_attempts} attempts; no UUID assigned")

    def lineage(self, device_uuid: str) -> list[str]:
        chain, current = [], self.records.get(device_uuid)
        while current is not None:
            chain.append(current["device_uuid"])
            current = self.records.get(current["replaces"]) if current["replaces"] else None
        return chain


def run_case(case: dict) -> list[str]:
    stream = iter(bytes.fromhex(h) for h in case.get("injected_random_uuid_bytes", []))
    clock = iter(case.get("clock_ms", []))
    issuer = DeviceUuidIssuer(case.get("version", 4), case.get("max_attempts", 4),
                              (lambda n: next(stream)) if "injected_random_uuid_bytes" in case else None,
                              (lambda: next(clock)) if "clock_ms" in case else None)
    refs, failures = {}, []
    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        try:
            if step["op"] == "issue":
                request = {k: refs.get(v, v) if k == "replaces" else v for k, v in step["request"].items()}
                record = issuer.issue(request, step["at"])
                if "as" in step:
                    refs[step["as"]] = record["device_uuid"]
                result = {k: record[k] for k in step.get("expect", {})}
                if "replaces" in result and result["replaces"] in refs.values():
                    result["replaces"] = next(k for k, v in refs.items() if v == result["replaces"])
            elif step["op"] == "same":
                result = refs[step["refs"][0]] == refs[step["refs"][1]]
            elif step["op"] == "lineage":
                chain = issuer.lineage(refs[step["ref"]])
                result = [next(k for k, v in refs.items() if v == u) for u in chain]
            elif step["op"] == "count":
                result = len(issuer.records)
            else:
                failures.append(f"{where}: unknown op")
                continue
        except UuidIssueError as error:
            if step.get("expect_error") != type(error).__name__:
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
        elif "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case)]


if __name__ == "__main__":
    import sys
    default = Path(__file__).resolve().parents[3] / "tests/fixtures/uad/tenant-device/device-uuid-generation.json"
    target = sys.argv[1] if len(sys.argv) > 1 else str(default)
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)

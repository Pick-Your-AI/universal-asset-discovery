# System overview

Source adapters for BOINC, Folding@home, Fleet/osquery, native platform collectors, SNMP, and future integrations emit a versioned canonical observation envelope. Ingestion authenticates, validates, stores raw evidence, normalizes, resolves device identity, matches catalog entries, and writes to the appropriate collection. APIs and dashboard provide a unified interface while preserving collection boundaries.

Discovery is separate from volunteer compute execution. No device is silently enrolled in workloads.

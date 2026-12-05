# Collector architecture

Collectors implement a versioned plugin contract for capability discovery, collection, health reporting, and secure submission. They must support bounded scheduling, resource controls, local buffering, offline retry, authenticated transport, version reporting, and safe update/rollback design. Platform capabilities are declared per field; unavailable values are unknown, not guessed.

BOINC and Folding@home adapters begin Phase 1. Fleet/osquery supplements software, process, service, configuration, network, and security discovery in Phase 2. Native mobile and other platform collectors are added based on verified OS APIs and management protocols.

package runtime

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	requiredEnvelopeKeys = []string{
		"source_id",
		"source_record_id",
		"device_id",
		"observation_id",
		"observed_at",
		"ingested_at",
		"collector_version",
		"schema_version",
		"raw_value",
		"normalized_value",
		"catalog_id",
		"match_confidence",
	}
	allowedEnvelopeKeys = map[string]bool{
		"source_id":         true,
		"source_record_id":  true,
		"device_id":         true,
		"observation_id":    true,
		"observed_at":       true,
		"ingested_at":       true,
		"collector_version": true,
		"schema_version":    true,
		"raw_value":         true,
		"normalized_value":  true,
		"catalog_id":        true,
		"match_confidence":  true,
		"quality":           true,
	}
	allowedQualityStates = map[string]bool{
		"observed":    true,
		"partial":     true,
		"unknown":     true,
		"conflicting": true,
	}

	// ForbiddenControlKeys matches services/ingest/validate/envelope/envelope_validator.py.
	ForbiddenControlKeys = map[string]bool{
		"workload_started": true,
		"project_attach":   true,
		"attach_project":   true,
		"benchmark":        true,
		"run_benchmarks":   true,
		"workload_control": true,
		"control":          true,
	}
)

func validateUUID(val any, field string) error {
	s, ok := val.(string)
	if !ok || !uuidRe.MatchString(s) {
		return newContractError("INVALID_UUID", field+" must be a lowercase UUID string", field)
	}
	return nil
}

func validateISODatetime(val any, field string) error {
	s, ok := val.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return newContractError("INVALID_DATETIME", field+" must be an ISO-8601 timestamp", field)
	}
	if !strings.Contains(s, "T") && !strings.Contains(s, "t") {
		return newContractError("INVALID_DATETIME", fmt.Sprintf("%s is not valid ISO-8601: %q", field, s), field)
	}
	// Check timezone presence explicitly before parsing.
	if _, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return nil
	}
	if _, err := time.Parse("2006-01-02T15:04:05Z07:00", s); err == nil {
		return nil
	}
	// Distinguish naive timestamp (valid date-time without offset) vs malformed timestamp.
	if _, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return newContractError("NAIVE_DATETIME", field+" must include timezone offset or 'Z'", field)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.999999999", s); err == nil {
		return newContractError("NAIVE_DATETIME", field+" must include timezone offset or 'Z'", field)
	}
	return newContractError("INVALID_DATETIME", fmt.Sprintf("%s is not valid ISO-8601: %q", field, s), field)
}

// FindForbiddenControlKey recursively scans maps and slices for disallowed control keys.
func FindForbiddenControlKey(val any, path string) (string, string) {
	switch typed := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := path + "." + k
			if ForbiddenControlKeys[strings.ToLower(k)] {
				return k, childPath
			}
			if hitKey, hitPath := FindForbiddenControlKey(typed[k], childPath); hitKey != "" {
				return hitKey, hitPath
			}
		}
	case []any:
		for idx, item := range typed {
			if hitKey, hitPath := FindForbiddenControlKey(item, fmt.Sprintf("%s[%d]", path, idx)); hitKey != "" {
				return hitKey, hitPath
			}
		}
	}
	return "", ""
}

// ValidateOutputRequest validates target_collection, compute_opt_in, manifest boundary, and v1 envelope.
func ValidateOutputRequest(rawBytes []byte) error {
	obj, err := decodeJSONObject(rawBytes)
	if err != nil {
		return newContractError("INVALID_RECORD_TYPE", "Output payload must be a JSON object", "")
	}

	targetCollection := "user_data"
	if tcVal, exists := obj["target_collection"]; exists {
		tcStr, ok := tcVal.(string)
		if !ok || strings.TrimSpace(tcStr) == "" {
			return newContractError("COLLECTION_BOUNDARY_VIOLATION", "target_collection must be a string", "target_collection")
		}
		targetCollection = tcStr
	} else {
		return newContractError("COLLECTION_BOUNDARY_VIOLATION", "target_collection is required and must be 'user_data'", "target_collection")
	}

	optInVal, hasOptIn := obj["compute_opt_in"]
	if !hasOptIn {
		return newContractError("COMPUTE_OPT_IN_FORBIDDEN", "compute_opt_in must be explicitly false for passive discovery", "compute_opt_in")
	}
	optInBool, ok := optInVal.(bool)
	if !ok || optInBool {
		return newContractError("COMPUTE_OPT_IN_FORBIDDEN", "compute_opt_in must be false in passive discovery", "compute_opt_in")
	}

	var manifest *PluginManifest
	if mVal, hasManifest := obj["manifest"]; hasManifest && mVal != nil {
		mMap, isObj := mVal.(map[string]any)
		if !isObj {
			return newContractError("INVALID_MANIFEST_ROOT", "manifest must be a JSON object", "manifest")
		}
		manifest, err = ValidateManifestMap(mMap)
		if err != nil {
			return err
		}
	}

	recordRaw, hasRecord := obj["record"]
	if !hasRecord {
		return newContractError("INVALID_RECORD_TYPE", "record object is required", "record")
	}
	recordMap, ok := recordRaw.(map[string]any)
	if !ok {
		return newContractError("INVALID_RECORD_TYPE", "Observation record must be a JSON object", "record")
	}

	return ValidateObservationRecord(manifest, recordMap, targetCollection)
}

// ValidateObservationRecord validates an observation envelope v1 record against collection and passive rules.
func ValidateObservationRecord(manifest *PluginManifest, record map[string]any, targetCollection string) error {
	if manifest != nil {
		allowed := false
		for _, tc := range manifest.TargetCollections {
			if tc == targetCollection {
				allowed = true
				break
			}
		}
		if !allowed {
			return newContractError(
				"COLLECTION_BOUNDARY_VIOLATION",
				fmt.Sprintf("Plugin %q cannot emit to %q", manifest.PluginID, targetCollection),
				"target_collection",
			)
		}
	}
	if targetCollection != "user_data" {
		return newContractError(
			"CATALOG_CONTAMINATION_BLOCKED",
			fmt.Sprintf("Raw/device-bound collector outputs must stay in user_data, never %q", targetCollection),
			"target_collection",
		)
	}
	if record == nil {
		return newContractError("INVALID_RECORD_TYPE", "Observation record must be a JSON object", "")
	}

	var extra []string
	for k := range record {
		if !allowedEnvelopeKeys[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return newContractError(
			"UNEXPECTED_ENVELOPE_FIELDS",
			"Additional properties are forbidden by v1 schema: "+strings.Join(extra, ", "),
			extra[0],
		)
	}

	var missing []string
	for _, k := range requiredEnvelopeKeys {
		if _, exists := record[k]; !exists {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return newContractError(
			"MISSING_ENVELOPE_FIELDS",
			"Missing required v1 envelope fields: "+strings.Join(missing, ", "),
			missing[0],
		)
	}

	for _, uuidField := range []string{"source_id", "device_id", "observation_id"} {
		if err := validateUUID(record[uuidField], uuidField); err != nil {
			return err
		}
	}

	sourceRecID, ok := record["source_record_id"].(string)
	if !ok || len(sourceRecID) < 1 || len(sourceRecID) > 256 {
		return newContractError(
			"INVALID_SOURCE_RECORD_ID",
			"source_record_id must be a string of length 1..256",
			"source_record_id",
		)
	}

	if err := validateISODatetime(record["observed_at"], "observed_at"); err != nil {
		return err
	}
	if err := validateISODatetime(record["ingested_at"], "ingested_at"); err != nil {
		return err
	}

	if sv, ok := record["schema_version"].(string); !ok || sv != "1.0.0" {
		return newContractError(
			"SCHEMA_VERSION_MISMATCH",
			fmt.Sprintf("schema_version must be '1.0.0', got %v", record["schema_version"]),
			"schema_version",
		)
	}

	collectorVer, ok := record["collector_version"].(string)
	if !ok || strings.TrimSpace(collectorVer) == "" {
		return newContractError(
			"INVALID_COLLECTOR_VERSION",
			"collector_version must be a non-empty string",
			"collector_version",
		)
	}

	if record["raw_value"] == nil {
		return newContractError(
			"MISSING_RAW_EVIDENCE",
			"raw_value must preserve original source payload rather than being null",
			"raw_value",
		)
	}

	if hitKey, hitPath := FindForbiddenControlKey(record["raw_value"], "raw_value"); hitKey != "" {
		return newContractError(
			"FORBIDDEN_CONTROL_KEY",
			fmt.Sprintf("Forbidden workload/control key %q in passive observation", hitKey),
			hitPath,
		)
	}
	if hitKey, hitPath := FindForbiddenControlKey(record["normalized_value"], "normalized_value"); hitKey != "" {
		return newContractError(
			"FORBIDDEN_CONTROL_KEY",
			fmt.Sprintf("Forbidden workload/control key %q in passive observation", hitKey),
			hitPath,
		)
	}
	if normMap, ok := record["normalized_value"].(map[string]any); ok {
		if passiveVal, exists := normMap["passive_only"]; exists {
			if b, isBool := passiveVal.(bool); !isBool || !b {
				return newContractError(
					"PASSIVE_ONLY_VIOLATION",
					"normalized_value.passive_only must be true",
					"normalized_value.passive_only",
				)
			}
		}
		if optInVal, exists := normMap["compute_opt_in"]; exists {
			if b, isBool := optInVal.(bool); !isBool || b {
				return newContractError(
					"COMPUTE_OPT_IN_FORBIDDEN",
					"normalized_value.compute_opt_in must be false",
					"normalized_value.compute_opt_in",
				)
			}
		}
	}

	catalogID := record["catalog_id"]
	matchConf := record["match_confidence"]
	if catalogID == nil {
		if matchConf != nil {
			return newContractError(
				"UNMATCHED_CONFIDENCE_NON_NULL",
				"match_confidence must be null when catalog_id is null",
				"match_confidence",
			)
		}
	} else {
		if err := validateUUID(catalogID, "catalog_id"); err != nil {
			return err
		}
		if matchConf != nil {
			num, ok := matchConf.(json.Number)
			if !ok {
				return newContractError(
					"INVALID_MATCH_CONFIDENCE",
					"match_confidence must be numeric in [0, 1]",
					"match_confidence",
				)
			}
			f, err := strconv.ParseFloat(num.String(), 64)
			if err != nil || f < 0 || f > 1 {
				return newContractError(
					"INVALID_MATCH_CONFIDENCE",
					"match_confidence must be in [0, 1]",
					"match_confidence",
				)
			}
		}
	}

	if qRaw, hasQuality := record["quality"]; hasQuality {
		qMap, ok := qRaw.(map[string]any)
		if !ok {
			return newContractError("INVALID_QUALITY", "quality must be an object", "quality")
		}
		var extraQ []string
		for k := range qMap {
			if k != "state" && k != "reasons" {
				extraQ = append(extraQ, k)
			}
		}
		if len(extraQ) > 0 {
			sort.Strings(extraQ)
			return newContractError(
				"INVALID_QUALITY_FIELDS",
				"Unexpected quality fields: "+strings.Join(extraQ, ", "),
				"quality",
			)
		}
		stateStr, ok := qMap["state"].(string)
		if !ok || !allowedQualityStates[stateStr] {
			return newContractError(
				"INVALID_QUALITY_STATE",
				"quality.state must be one of observed, partial, unknown, conflicting",
				"quality.state",
			)
		}
		if reasonsRaw, hasReasons := qMap["reasons"]; hasReasons {
			reasonsList, ok := reasonsRaw.([]any)
			if !ok {
				return newContractError(
					"INVALID_QUALITY_REASONS",
					"quality.reasons must be a list of non-empty strings",
					"quality.reasons",
				)
			}
			for _, item := range reasonsList {
				s, isStr := item.(string)
				if !isStr || len(s) < 1 {
					return newContractError(
						"INVALID_QUALITY_REASONS",
						"quality.reasons must be a list of non-empty strings",
						"quality.reasons",
					)
				}
			}
		}
	}

	return nil
}

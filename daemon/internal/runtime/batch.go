package runtime

import (
	"fmt"
	"sort"
)

const (
	MaxBatchBytes       = 1_048_576
	MaxBatchRecords     = 500
	SupportedBatchVer   = "1.0.0"
)

var allowedBatchKeys = map[string]bool{
	"batch_version":  true,
	"batch_id":       true,
	"observations":   true,
	"compute_opt_in": true,
}

// BatchCheckResult summarizes a validated batch payload.
type BatchCheckResult struct {
	Valid       bool   `json:"valid"`
	BatchID     string `json:"batch_id,omitempty"`
	RecordCount int    `json:"record_count"`
	ByteSize    int    `json:"byte_size"`
	Code        string `json:"code"`
	Reason      string `json:"reason"`
	Field       string `json:"field,omitempty"`
}

// CheckBatchBytes enforces MAX_BATCH_BYTES, MAX_RECORDS, batch_version, compute_opt_in == false,
// v1 envelope compliance, and absence of forbidden control keys across the entire batch.
func CheckBatchBytes(rawBytes []byte) (BatchCheckResult, error) {
	byteSize := len(rawBytes)
	if byteSize > MaxBatchBytes {
		err := newContractError(
			"BATCH_TOO_LARGE",
			fmt.Sprintf("batch size %d bytes exceeds MAX_BATCH_BYTES=%d", byteSize, MaxBatchBytes),
			"batch",
		)
		return BatchCheckResult{
			Valid:    false,
			ByteSize: byteSize,
			Code:     err.Code,
			Reason:   err.Message,
			Field:    err.Field,
		}, err
	}

	obj, err := decodeJSONObject(rawBytes)
	if err != nil {
		ce := newContractError("MALFORMED_BATCH", "batch body is not a valid JSON object", "")
		return BatchCheckResult{Valid: false, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message}, ce
	}

	var extra []string
	for k := range obj {
		if !allowedBatchKeys[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		ce := newContractError(
			"MALFORMED_BATCH",
			"unexpected batch keys: "+extra[0],
			extra[0],
		)
		return BatchCheckResult{Valid: false, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	batchVer, ok := obj["batch_version"].(string)
	if !ok || batchVer != SupportedBatchVer {
		ce := newContractError(
			"UNSUPPORTED_BATCH_VERSION",
			fmt.Sprintf("batch_version must be %q, got %v", SupportedBatchVer, obj["batch_version"]),
			"batch_version",
		)
		return BatchCheckResult{Valid: false, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	batchID, ok := obj["batch_id"].(string)
	if !ok || !uuidRe.MatchString(batchID) {
		ce := newContractError("MALFORMED_BATCH", "batch_id must be a lowercase UUID string", "batch_id")
		return BatchCheckResult{Valid: false, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	optInRaw, hasOptIn := obj["compute_opt_in"]
	if !hasOptIn {
		ce := newContractError("COMPUTE_OPT_IN_FORBIDDEN", "batch compute_opt_in must be explicitly false", "compute_opt_in")
		return BatchCheckResult{Valid: false, BatchID: batchID, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}
	optInBool, ok := optInRaw.(bool)
	if !ok || optInBool {
		ce := newContractError("COMPUTE_OPT_IN_FORBIDDEN", "batch compute_opt_in must be false in passive discovery", "compute_opt_in")
		return BatchCheckResult{Valid: false, BatchID: batchID, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	obsRaw, hasObs := obj["observations"]
	if !hasObs {
		ce := newContractError("MALFORMED_BATCH", "observations list is required", "observations")
		return BatchCheckResult{Valid: false, BatchID: batchID, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}
	obsList, ok := obsRaw.([]any)
	if !ok {
		ce := newContractError("MALFORMED_BATCH", "observations must be a JSON array", "observations")
		return BatchCheckResult{Valid: false, BatchID: batchID, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	recordCount := len(obsList)
	if recordCount == 0 {
		ce := newContractError("EMPTY_BATCH", "at least one observation is required", "observations")
		return BatchCheckResult{Valid: false, BatchID: batchID, RecordCount: 0, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}
	if recordCount > MaxBatchRecords {
		ce := newContractError(
			"TOO_MANY_RECORDS",
			fmt.Sprintf("record count %d exceeds MAX_RECORDS=%d", recordCount, MaxBatchRecords),
			"observations",
		)
		return BatchCheckResult{Valid: false, BatchID: batchID, RecordCount: recordCount, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	if hitKey, hitPath := FindForbiddenControlKey(obsList, "observations"); hitKey != "" {
		ce := newContractError(
			"FORBIDDEN_CONTROL_KEY",
			fmt.Sprintf("Forbidden workload/control key %q in batch", hitKey),
			hitPath,
		)
		return BatchCheckResult{Valid: false, BatchID: batchID, RecordCount: recordCount, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
	}

	for idx, item := range obsList {
		recMap, isMap := item.(map[string]any)
		if !isMap {
			ce := newContractError(
				"MALFORMED_ENVELOPE",
				fmt.Sprintf("observations[%d] must be a JSON object", idx),
				fmt.Sprintf("observations[%d]", idx),
			)
			return BatchCheckResult{Valid: false, BatchID: batchID, RecordCount: recordCount, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
		}
		if err := ValidateObservationRecord(nil, recMap, "user_data"); err != nil {
			ce := err.(*ContractError)
			return BatchCheckResult{Valid: false, BatchID: batchID, RecordCount: recordCount, ByteSize: byteSize, Code: ce.Code, Reason: ce.Message, Field: ce.Field}, ce
		}
	}

	return BatchCheckResult{
		Valid:       true,
		BatchID:     batchID,
		RecordCount: recordCount,
		ByteSize:    byteSize,
		Code:        "BATCH_VALID",
		Reason:      fmt.Sprintf("Validated %d observation(s) (%d bytes) within passive bounds", recordCount, byteSize),
	}, nil
}

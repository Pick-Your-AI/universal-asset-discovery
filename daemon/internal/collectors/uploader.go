package collectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	uadrt "github.com/Pick-Your-AI/universal-asset-discovery/daemon/internal/runtime"
)

const (
	// CollectorVersion is stamped into emitted v1 observation envelopes.
	CollectorVersion = "0.1.0-spike"

	// DefaultSourceID and DefaultDeviceID provide valid lowercase UUID defaults for loopback runs.
	DefaultSourceID = "00000000-0000-4000-8000-000000000101"
	DefaultDeviceID = "00000000-0000-4000-8000-000000000201"

	// UploadRoute is the canonical ingest batch endpoint path.
	UploadRoute = "/v1/observations:batch"

	// MaxBatchBytes and MaxBatchRecords mirror uadrt bounds.
	MaxBatchBytes   = uadrt.MaxBatchBytes
	MaxBatchRecords = uadrt.MaxBatchRecords
	BatchVersion    = uadrt.SupportedBatchVer
)

var (
	loopbackHosts = map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
		"localhost": true,
	}

	bearerScrubRe = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]+`)
	authHdrRe     = regexp.MustCompile(`(?i)(Authorization\s*:\s*)([^\r\n]+)`)
	sha256HexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// CollectorError is a fail-closed, secret-scrubbed collector error with deterministic code.
type CollectorError struct {
	Code       string `json:"code"`
	Reason     string `json:"reason"`
	StatusCode int    `json:"status_code,omitempty"`
}

func (e *CollectorError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("[%s] (status=%d) %s", e.Code, e.StatusCode, e.Reason)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Reason)
}

func newCollectorError(code, reason string) *CollectorError {
	return &CollectorError{Code: code, Reason: reason}
}

func newCollectorStatusError(code, reason string, statusCode int) *CollectorError {
	return &CollectorError{Code: code, Reason: reason, StatusCode: statusCode}
}

// ValidateLoopbackHost restricts targets to 127.0.0.1, ::1, or localhost.
func ValidateLoopbackHost(host string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(normalized, "[") && strings.HasSuffix(normalized, "]") {
		normalized = normalized[1 : len(normalized)-1]
	}
	if !loopbackHosts[normalized] {
		return "", newCollectorError(
			"DESTINATION_NOT_ALLOWED",
			fmt.Sprintf("non-loopback host %q is forbidden", host),
		)
	}
	return normalized, nil
}

// ValidatePort ensures port is in 1..65535 and never legacy FAH v7 port 36330.
func ValidatePort(port int) (int, error) {
	if port < 1 || port > 65535 {
		return 0, newCollectorError(
			"INSECURE_CONFIGURATION",
			fmt.Sprintf("invalid TCP port %d", port),
		)
	}
	if port == uadrt.FahLegacyV7Port {
		return 0, newCollectorError(
			"LEGACY_FAH_V7_PORT_FORBIDDEN",
			fmt.Sprintf("legacy Folding@home v7 TCP port %d is forbidden", uadrt.FahLegacyV7Port),
		)
	}
	return port, nil
}

// ScrubSecretText removes Authorization headers, Bearer tokens, and explicit secret strings.
func ScrubSecretText(text string, secrets ...string) string {
	scrubbed := bearerScrubRe.ReplaceAllString(text, "${1}[REDACTED]")
	scrubbed = authHdrRe.ReplaceAllString(scrubbed, "${1}[REDACTED]")
	for _, secret := range secrets {
		trimmed := strings.TrimSpace(secret)
		if trimmed == "" {
			continue
		}
		scrubbed = strings.ReplaceAll(scrubbed, trimmed, "[REDACTED]")
		if strings.HasPrefix(strings.ToLower(trimmed), "bearer ") {
			tokenOnly := strings.TrimSpace(trimmed[7:])
			if tokenOnly != "" {
				scrubbed = strings.ReplaceAll(scrubbed, tokenOnly, "[REDACTED]")
			}
		}
	}
	return scrubbed
}

// DeterministicUUID derives a valid lowercase v4-formatted UUID from a seed string.
func DeterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	hexStr := hex.EncodeToString(sum[:16])
	return fmt.Sprintf(
		"%s-%s-%s-%s-%s",
		hexStr[0:8],
		hexStr[8:12],
		hexStr[12:16],
		hexStr[16:20],
		hexStr[20:32],
	)
}

// BuildObservationEnvelope constructs and validates a user_data observation envelope v1.
func BuildObservationEnvelope(
	sourceID string,
	deviceID string,
	sourceRecordID string,
	observationID string,
	observedAt string,
	rawValue map[string]any,
	normalizedValue map[string]any,
	qualityState string,
	qualityReasons []string,
) (map[string]any, error) {
	if strings.TrimSpace(sourceID) == "" {
		sourceID = DefaultSourceID
	}
	if strings.TrimSpace(deviceID) == "" {
		deviceID = DefaultDeviceID
	}
	if strings.TrimSpace(observationID) == "" {
		observationID = DeterministicUUID(sourceID + ":" + deviceID + ":" + sourceRecordID + ":" + observedAt)
	}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(observedAt) == "" {
		observedAt = nowTS
	}
	if strings.TrimSpace(qualityState) == "" {
		qualityState = "observed"
	}

	if normalizedValue == nil {
		normalizedValue = map[string]any{}
	}
	normalizedCopy := make(map[string]any, len(normalizedValue)+2)
	for k, v := range normalizedValue {
		normalizedCopy[k] = v
	}
	normalizedCopy["passive_only"] = true
	normalizedCopy["compute_opt_in"] = false

	reasonsAny := make([]any, 0, len(qualityReasons))
	for _, r := range qualityReasons {
		if strings.TrimSpace(r) != "" {
			reasonsAny = append(reasonsAny, r)
		}
	}

	obs := map[string]any{
		"source_id":         sourceID,
		"source_record_id":  sourceRecordID,
		"device_id":         deviceID,
		"observation_id":    observationID,
		"observed_at":       observedAt,
		"ingested_at":       nowTS,
		"collector_version": CollectorVersion,
		"schema_version":    "1.0.0",
		"raw_value":         rawValue,
		"normalized_value":  normalizedCopy,
		"catalog_id":        nil,
		"match_confidence":  nil,
		"quality": map[string]any{
			"state":   qualityState,
			"reasons": reasonsAny,
		},
	}

	if err := uadrt.ValidateObservationRecord(nil, obs, "user_data"); err != nil {
		return nil, err
	}
	return obs, nil
}

// BatchPayload represents the POST /v1/observations:batch request body.
type BatchPayload struct {
	BatchVersion string           `json:"batch_version"`
	BatchID      string           `json:"batch_id"`
	ComputeOptIn *bool            `json:"compute_opt_in"`
	Observations []map[string]any `json:"observations"`
}

// UploaderConfig configures the POST /v1/observations:batch client.
// CLI subcommands default LoopbackOnly to true; Go library callers should set
// LoopbackOnly: true unless explicit AllowedHosts are approved.
type UploaderConfig struct {
	EndpointURL      string
	Timeout          time.Duration
	LoopbackOnly     bool
	AllowedHosts     []string
	BearerToken      string
	RootCAs          *x509.CertPool
	CAFile           string
	PinnedLeafSHA256 string
}

// UploadReceipt summarizes an accepted batch upload.
type UploadReceipt struct {
	StatusCode     int            `json:"status_code"`
	EndpointURL    string         `json:"endpoint_url"`
	BatchID        string         `json:"batch_id"`
	IdempotencyKey string         `json:"idempotency_key"`
	RecordCount    int            `json:"record_count"`
	ByteSize       int            `json:"byte_size"`
	ResponseBody   map[string]any `json:"response_body,omitempty"`
	Counts         *UploadCounts  `json:"counts,omitempty"`
}

// UploadCounts holds the per-record outcome counts from the ingest receipt
// (receipt.counts in the 202 response of POST /v1/observations:batch).
// "duplicate" means the server already stored the same record; it is not a failure.
type UploadCounts struct {
	Accepted  int `json:"accepted"`
	Duplicate int `json:"duplicate"`
	Conflict  int `json:"conflict"`
	Rejected  int `json:"rejected"`
}

// ingestReceiptCounts is the strict decode shape for receipt.counts.
// Pointer fields let the parser tell a missing count from a zero count.
type ingestReceiptCounts struct {
	Receipt *struct {
		Counts *struct {
			Accepted  *int `json:"accepted"`
			Duplicate *int `json:"duplicate"`
			Conflict  *int `json:"conflict"`
			Rejected  *int `json:"rejected"`
		} `json:"counts"`
	} `json:"receipt"`
}

// parseUploadCounts reads receipt.counts from a 2xx ingest response body.
// It fails closed when the counts are missing, negative, or do not add up to
// the number of records that the daemon sent.
func parseUploadCounts(respBytes []byte, recordCount int) (*UploadCounts, error) {
	var env ingestReceiptCounts
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return nil, fmt.Errorf("ingest response is not a JSON receipt: %v", err)
	}
	if env.Receipt == nil || env.Receipt.Counts == nil {
		return nil, errors.New("ingest response has no receipt.counts")
	}
	c := env.Receipt.Counts
	fields := []struct {
		name string
		v    *int
	}{{"accepted", c.Accepted}, {"duplicate", c.Duplicate}, {"conflict", c.Conflict}, {"rejected", c.Rejected}}
	total := 0
	for _, f := range fields {
		if f.v == nil {
			return nil, fmt.Errorf("ingest receipt.counts.%s is missing", f.name)
		}
		if *f.v < 0 {
			return nil, fmt.Errorf("ingest receipt.counts.%s is negative", f.name)
		}
		total += *f.v
	}
	if total != recordCount {
		return nil, fmt.Errorf("ingest receipt.counts total %d does not match %d records sent", total, recordCount)
	}
	return &UploadCounts{Accepted: *c.Accepted, Duplicate: *c.Duplicate, Conflict: *c.Conflict, Rejected: *c.Rejected}, nil
}

// BatchUploader sends validated passive-only batches to POST /v1/observations:batch.
type BatchUploader struct {
	endpointURL string
	client      *http.Client
	bearerToken string
}

// NewBatchUploader constructs a bounded, fail-closed batch uploader.
func NewBatchUploader(cfg UploaderConfig) (*BatchUploader, error) {
	if strings.TrimSpace(cfg.EndpointURL) == "" {
		return nil, newCollectorError("INSECURE_CONFIGURATION", "uploader endpoint URL is required")
	}
	parsed, err := url.Parse(cfg.EndpointURL)
	if err != nil || parsed.Host == "" {
		return nil, newCollectorError("INVALID_ENDPOINT", fmt.Sprintf("invalid uploader URL %q", cfg.EndpointURL))
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("unsupported uploader scheme %q", parsed.Scheme))
	}
	if parsed.User != nil {
		return nil, newCollectorError("INSECURE_CONFIGURATION", "embedded URL credentials are prohibited")
	}

	host := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	allowed := map[string]bool{}
	for _, h := range cfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}
	if cfg.LoopbackOnly && !loopbackHosts[host] && !allowed[host] {
		return nil, newCollectorError(
			"DESTINATION_NOT_ALLOWED",
			fmt.Sprintf("non-loopback uploader host %q is forbidden", host),
		)
	}
	if scheme == "http" && !loopbackHosts[host] && !allowed[host] {
		return nil, newCollectorError(
			"INSECURE_CONFIGURATION",
			"plaintext http:// uploader endpoint is only permitted on loopback",
		)
	}
	if portStr := parsed.Port(); portStr != "" {
		p, err := parsePortString(portStr)
		if err != nil {
			return nil, err
		}
		if _, err := ValidatePort(p); err != nil {
			return nil, err
		}
	}

	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = UploadRoute
	} else if !strings.HasSuffix(parsed.Path, UploadRoute) {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + UploadRoute
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	rootCAs := cfg.RootCAs
	if rootCAs == nil && strings.TrimSpace(cfg.CAFile) != "" {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("cannot read CA file: %v", err))
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, newCollectorError("INSECURE_CONFIGURATION", "failed to parse CA PEM")
		}
		rootCAs = pool
	}

	pin := strings.ToLower(strings.TrimSpace(cfg.PinnedLeafSHA256))
	if pin != "" && !sha256HexRe.MatchString(pin) {
		return nil, newCollectorError("INSECURE_CONFIGURATION", "pinned_leaf_sha256 must be 64 lowercase hex characters")
	}

	tr := &http.Transport{
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	if scheme == "https" {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    rootCAs,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.Version != tls.VersionTLS13 {
					return errors.New("TLS 1.3 is required")
				}
				if pin != "" {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("peer presented no certificate")
					}
					return verifyLeafCertPin(cs.PeerCertificates[0], pin)
				}
				return nil
			},
		}
		tr.TLSClientConfig = tlsCfg
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return newCollectorError("REDIRECT_PROHIBITED", "HTTP 3xx redirects are prohibited")
		},
	}

	return &BatchUploader{
		endpointURL: parsed.String(),
		client:      client,
		bearerToken: strings.TrimSpace(cfg.BearerToken),
	}, nil
}

// ValidateBatchPreSend validates a BatchPayload (version, compute_opt_in=false, bounds,
// control keys, v1 envelopes) and returns canonical serialized bytes.
func ValidateBatchPreSend(payload BatchPayload) ([]byte, uadrt.BatchCheckResult, error) {
	if payload.ComputeOptIn == nil {
		err := newCollectorError("COMPUTE_OPT_IN_FORBIDDEN", "batch compute_opt_in must be explicitly false")
		return nil, uadrt.BatchCheckResult{Valid: false, Code: err.Code, Reason: err.Reason, Field: "compute_opt_in"}, err
	}
	if *payload.ComputeOptIn {
		err := newCollectorError("COMPUTE_OPT_IN_FORBIDDEN", "batch compute_opt_in must be false in passive discovery")
		return nil, uadrt.BatchCheckResult{Valid: false, Code: err.Code, Reason: err.Reason, Field: "compute_opt_in"}, err
	}
	if payload.BatchVersion != BatchVersion {
		err := newCollectorError("UNSUPPORTED_BATCH_VERSION", fmt.Sprintf("batch_version must be %q, got %q", BatchVersion, payload.BatchVersion))
		return nil, uadrt.BatchCheckResult{Valid: false, Code: err.Code, Reason: err.Reason, Field: "batch_version"}, err
	}
	if len(payload.Observations) == 0 {
		err := newCollectorError("EMPTY_BATCH", "at least one observation is required")
		return nil, uadrt.BatchCheckResult{Valid: false, Code: err.Code, Reason: err.Reason, Field: "observations"}, err
	}
	if len(payload.Observations) > MaxBatchRecords {
		err := newCollectorError("TOO_MANY_RECORDS", fmt.Sprintf("record count %d exceeds MAX_RECORDS=%d", len(payload.Observations), MaxBatchRecords))
		return nil, uadrt.BatchCheckResult{Valid: false, RecordCount: len(payload.Observations), Code: err.Code, Reason: err.Reason, Field: "observations"}, err
	}

	rawBytes, err := json.Marshal(payload)
	if err != nil {
		ce := newCollectorError("MALFORMED_BATCH", fmt.Sprintf("failed to marshal batch: %v", err))
		return nil, uadrt.BatchCheckResult{Valid: false, Code: ce.Code, Reason: ce.Reason}, ce
	}
	res, checkErr := uadrt.CheckBatchBytes(rawBytes)
	if checkErr != nil {
		return nil, res, checkErr
	}
	return rawBytes, res, nil
}

// ComputeIdempotencyKey generates a deterministic idempotency key from batch bytes.
func ComputeIdempotencyKey(batchID string, rawBytes []byte) string {
	sum := sha256.Sum256(rawBytes)
	return fmt.Sprintf("uad-%s-%s", batchID, hex.EncodeToString(sum[:12]))
}

// UploadRawBatch validates raw JSON batch bytes pre-send and POSTs to /v1/observations:batch.
//
// After a 2xx response it reads the per-record counts in the receipt. If any
// record was rejected or in conflict, or the counts are missing or wrong, it
// returns a *CollectorError (RECORDS_REJECTED or RECEIPT_INVALID) together
// with the non-nil receipt, so that the caller can show the server's answer.
func (u *BatchUploader) UploadRawBatch(ctx context.Context, rawBytes []byte, idempotencyKey string) (*UploadReceipt, error) {
	checkRes, err := uadrt.CheckBatchBytes(rawBytes)
	if err != nil {
		return nil, err
	}
	return u.sendValidatedBatch(ctx, rawBytes, checkRes, idempotencyKey)
}

// UploadBatch validates a BatchPayload pre-send and POSTs to /v1/observations:batch.
// The result contract is the same as UploadRawBatch.
func (u *BatchUploader) UploadBatch(ctx context.Context, payload BatchPayload, idempotencyKey string) (*UploadReceipt, error) {
	rawBytes, checkRes, err := ValidateBatchPreSend(payload)
	if err != nil {
		return nil, err
	}
	return u.sendValidatedBatch(ctx, rawBytes, checkRes, idempotencyKey)
}

func (u *BatchUploader) sendValidatedBatch(
	ctx context.Context,
	rawBytes []byte,
	checkRes uadrt.BatchCheckResult,
	idempotencyKey string,
) (*UploadReceipt, error) {
	idemKey := strings.TrimSpace(idempotencyKey)
	if idemKey == "" {
		idemKey = ComputeIdempotencyKey(checkRes.BatchID, rawBytes)
	}
	if strings.ContainsAny(idemKey, "\r\n") {
		return nil, newCollectorError("INVALID_IDEMPOTENCY_KEY", "Idempotency-Key must not contain CR/LF")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.endpointURL, bytes.NewReader(rawBytes))
	if err != nil {
		return nil, newCollectorError("REQUEST_BUILD_FAILED", ScrubSecretText(err.Error(), u.bearerToken))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", idemKey)
	req.Header.Set("X-Request-Id", DeterministicUUID(idemKey))
	if u.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+u.bearerToken)
	}

	resp, err := u.client.Do(req)
	if err != nil {
		var ce *CollectorError
		if errors.As(err, &ce) {
			return nil, newCollectorError(ce.Code, ScrubSecretText(ce.Reason, u.bearerToken))
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			if errors.As(urlErr.Err, &ce) {
				return nil, newCollectorError(ce.Code, ScrubSecretText(ce.Reason, u.bearerToken))
			}
		}
		return nil, newCollectorError("UPLOAD_FAILED", ScrubSecretText(err.Error(), u.bearerToken))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, newCollectorStatusError(
			"REDIRECT_PROHIBITED",
			fmt.Sprintf("HTTP %d redirect refused", resp.StatusCode),
			resp.StatusCode,
		)
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, int64(MaxBatchBytes)+1))
	if err != nil {
		return nil, newCollectorError("READ_FAILED", ScrubSecretText(err.Error(), u.bearerToken))
	}
	if len(respBytes) > MaxBatchBytes {
		return nil, newCollectorError("PAYLOAD_TOO_LARGE", "ingest response exceeded max batch size")
	}

	var parsedBody map[string]any
	if len(bytes.TrimSpace(respBytes)) > 0 {
		_ = json.Unmarshal(respBytes, &parsedBody)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := "UPLOAD_REJECTED"
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			code = "REJECTED_AUTH"
		case http.StatusForbidden:
			code = "PERMISSION_DENIED"
		case http.StatusRequestEntityTooLarge:
			code = "BATCH_TOO_LARGE"
		case http.StatusTooManyRequests:
			code = "RATE_LIMITED"
		}
		return nil, newCollectorStatusError(
			code,
			ScrubSecretText(fmt.Sprintf("ingest returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes))), u.bearerToken),
			resp.StatusCode,
		)
	}

	receipt := &UploadReceipt{
		StatusCode:     resp.StatusCode,
		EndpointURL:    u.endpointURL,
		BatchID:        checkRes.BatchID,
		IdempotencyKey: idemKey,
		RecordCount:    checkRes.RecordCount,
		ByteSize:       checkRes.ByteSize,
		ResponseBody:   parsedBody,
	}

	// A 2xx status only means the batch envelope was accepted. The server
	// decides per record, so read receipt.counts before reporting success.
	counts, err := parseUploadCounts(respBytes, checkRes.RecordCount)
	if err != nil {
		return receipt, newCollectorStatusError(
			"RECEIPT_INVALID",
			ScrubSecretText(err.Error(), u.bearerToken),
			resp.StatusCode,
		)
	}
	receipt.Counts = counts
	if counts.Rejected > 0 || counts.Conflict > 0 {
		return receipt, newCollectorStatusError(
			"RECORDS_REJECTED",
			fmt.Sprintf(
				"ingest did not store %d of %d records (rejected=%d conflict=%d accepted=%d duplicate=%d)",
				counts.Rejected+counts.Conflict, checkRes.RecordCount,
				counts.Rejected, counts.Conflict, counts.Accepted, counts.Duplicate,
			),
			resp.StatusCode,
		)
	}
	return receipt, nil
}

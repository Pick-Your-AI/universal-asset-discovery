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
	"strconv"
	"strings"
	"time"
)

const (
	// FleetDefaultMaxPayloadBytes caps Fleet REST responses at 256 KiB.
	FleetDefaultMaxPayloadBytes = 262144
)

var (
	fleetProhibitedFragments = []string{
		"/enroll_secret",
		"/enroll_secrets",
		"/enrollment_profiles",
		"/scripts/run",
		"/queries/run",
		"/software/install",
		"/setup",
		"/users",
		"/invites",
	}
	fleetProhibitedHostActionRe = regexp.MustCompile(`^/api/v1/fleet/hosts/[^/]+/(?:lock|unlock|wipe|refetch|transfer|mdm/commands)$`)
)

// FleetConfig configures the TLS 1.3 GET-only Fleet REST client.
// CLI subcommands default LoopbackOnly to true; Go library callers should set
// LoopbackOnly: true unless explicit AllowedHosts are approved.
type FleetConfig struct {
	Timeout          time.Duration
	MaxPayloadBytes  int
	LoopbackOnly     bool
	AllowedHosts     []string
	RootCAs          *x509.CertPool
	CAFile           string
	PinnedLeafSHA256 string
	BearerToken      string
}

// FleetResponse represents a bounded, redacted Fleet REST GET response.
type FleetResponse struct {
	StatusCode int               `json:"status_code"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       map[string]any    `json:"body"`
	TLSVersion string            `json:"tls_version"`
}

// FleetClient is a TLS 1.3 GET-only REST client with CheckRedirect fail-closed and cert pinning.
type FleetClient struct {
	httpClient      *http.Client
	maxPayloadBytes int
	loopbackOnly    bool
	allowedHosts    map[string]bool
	bearerToken     string
}

func parsePortString(portStr string) (int, error) {
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("invalid TCP port %q", portStr))
	}
	return p, nil
}

// LeafCertDERPin returns the lowercase hex SHA-256 digest of a certificate's DER encoding.
func LeafCertDERPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// LeafCertSPKIPin returns the lowercase hex SHA-256 digest of a certificate's SubjectPublicKeyInfo.
func LeafCertSPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func verifyLeafCertPin(cert *x509.Certificate, expectedHex string) error {
	if cert == nil {
		return errors.New("peer presented no certificate")
	}
	derPin := LeafCertDERPin(cert)
	spkiPin := LeafCertSPKIPin(cert)
	if derPin != expectedHex && spkiPin != expectedHex {
		return fmt.Errorf("peer certificate pin mismatch: got der=%s spki=%s", derPin, spkiPin)
	}
	return nil
}

// NewFleetClient builds a TLS 1.3 GET-only FleetClient with optional leaf DER/SPKI SHA-256 pinning.
func NewFleetClient(cfg FleetConfig) (*FleetClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	maxPayload := cfg.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = FleetDefaultMaxPayloadBytes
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
		return nil, newCollectorError(
			"INSECURE_CONFIGURATION",
			"pinned_leaf_sha256 must be a 64-char lowercase hex SHA-256 digest",
		)
	}

	allowed := make(map[string]bool, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed != "" {
			allowed[trimmed] = true
		}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		RootCAs:    rootCAs,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return fmt.Errorf("TLS 1.3 required, negotiated 0x%04x", cs.Version)
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("peer presented no certificate")
			}
			if pin != "" {
				return verifyLeafCertPin(cs.PeerCertificates[0], pin)
			}
			return nil
		},
	}

	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return newCollectorError("REDIRECT_PROHIBITED", "HTTP 3xx redirects are prohibited; CheckRedirect failed closed")
		},
	}

	return &FleetClient{
		httpClient:      client,
		maxPayloadBytes: maxPayload,
		loopbackOnly:    cfg.LoopbackOnly,
		allowedHosts:    allowed,
		bearerToken:     strings.TrimSpace(cfg.BearerToken),
	}, nil
}

func (c *FleetClient) validateRequestPreWire(method, rawURL string) (*url.URL, error) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if upperMethod != http.MethodGet {
		return nil, newCollectorError(
			"PROHIBITED_WRITE",
			fmt.Sprintf("Fleet REST client is strictly GET-only, refused %q", upperMethod),
		)
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return nil, newCollectorError("INVALID_ENDPOINT", fmt.Sprintf("invalid Fleet URL %q", rawURL))
	}
	if strings.ToLower(parsed.Scheme) != "https" {
		return nil, newCollectorError(
			"INSECURE_CONFIGURATION",
			fmt.Sprintf("HTTPS is required for Fleet REST, got scheme %q", parsed.Scheme),
		)
	}
	if parsed.User != nil {
		return nil, newCollectorError("INSECURE_CONFIGURATION", "embedded URL credentials are prohibited")
	}
	host := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	if c.loopbackOnly && !loopbackHosts[host] && !c.allowedHosts[host] {
		return nil, newCollectorError(
			"DESTINATION_NOT_ALLOWED",
			fmt.Sprintf("host %q is not loopback or explicitly allowed", host),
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
	pathOnly := parsed.Path
	for _, frag := range fleetProhibitedFragments {
		if strings.Contains(pathOnly, frag) {
			return nil, newCollectorError(
				"PROHIBITED_WRITE",
				fmt.Sprintf("Fleet path %q accesses prohibited write/enroll surface", pathOnly),
			)
		}
	}
	if fleetProhibitedHostActionRe.MatchString(pathOnly) {
		return nil, newCollectorError(
			"PROHIBITED_WRITE",
			fmt.Sprintf("Fleet host action path %q is prohibited", pathOnly),
		)
	}
	return parsed, nil
}

// Get executes a bounded TLS 1.3 GET request, failing closed on 3xx, cert pin mismatch, or HTTP errors,
// and scrubbing Authorization / Bearer secrets from all returned errors.
func (c *FleetClient) Get(ctx context.Context, rawURL string, extraHeaders map[string]string) (*FleetResponse, error) {
	return c.Do(ctx, http.MethodGet, rawURL, extraHeaders)
}

// Do enforces GET-only pre-wire and executes a bounded TLS 1.3 request.
func (c *FleetClient) Do(ctx context.Context, method, rawURL string, extraHeaders map[string]string) (*FleetResponse, error) {
	parsed, err := c.validateRequestPreWire(method, rawURL)
	if err != nil {
		return nil, err
	}

	var secrets []string
	if c.bearerToken != "" {
		secrets = append(secrets, c.bearerToken, "Bearer "+c.bearerToken)
	}
	for k, v := range extraHeaders {
		lowerK := strings.ToLower(strings.TrimSpace(k))
		if lowerK == "authorization" || lowerK == "x-api-key" || lowerK == "token" {
			if strings.TrimSpace(v) != "" {
				secrets = append(secrets, v)
			}
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, newCollectorError("REQUEST_BUILD_FAILED", ScrubSecretText(err.Error(), secrets...))
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if c.bearerToken != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		var ce *CollectorError
		if errors.As(err, &ce) {
			return nil, newCollectorError(ce.Code, ScrubSecretText(ce.Reason, secrets...))
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			if errors.As(urlErr.Err, &ce) {
				return nil, newCollectorError(ce.Code, ScrubSecretText(ce.Reason, secrets...))
			}
		}
		errMsg := ScrubSecretText(err.Error(), secrets...)
		if strings.Contains(strings.ToLower(errMsg), "pin mismatch") ||
			strings.Contains(strings.ToLower(errMsg), "certificate") ||
			strings.Contains(strings.ToLower(errMsg), "tls") ||
			strings.Contains(strings.ToLower(errMsg), "x509") {
			return nil, newCollectorError("TLS_ERROR", errMsg)
		}
		return nil, newCollectorError("CONNECTION_ERROR", errMsg)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, newCollectorStatusError(
			"REDIRECT_PROHIBITED",
			fmt.Sprintf("HTTP %d redirect refused; redirects are disabled", resp.StatusCode),
			resp.StatusCode,
		)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.maxPayloadBytes)+1))
	if err != nil {
		return nil, newCollectorError("CONNECTION_ERROR", ScrubSecretText(err.Error(), secrets...))
	}
	if len(rawBody) > c.maxPayloadBytes {
		return nil, newCollectorError(
			"PAYLOAD_TOO_LARGE",
			fmt.Sprintf("Fleet response exceeded maxPayloadBytes (%d)", c.maxPayloadBytes),
		)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := "UNEXPECTED_STATUS"
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			code = "REJECTED_AUTH"
		case http.StatusForbidden:
			code = "PERMISSION_DENIED"
		case http.StatusPaymentRequired:
			code = "EDITION_GATED"
		case http.StatusNotFound:
			code = "UNKNOWN_TARGET"
		case http.StatusTooManyRequests:
			code = "RATE_LIMITED"
		}
		return nil, newCollectorStatusError(
			code,
			ScrubSecretText(fmt.Sprintf("Fleet returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawBody))), secrets...),
			resp.StatusCode,
		)
	}

	bodyMap := map[string]any{}
	if len(bytes.TrimSpace(rawBody)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.UseNumber()
		var decoded any
		if err := dec.Decode(&decoded); err != nil {
			return nil, newCollectorError("MALFORMED_RESPONSE", ScrubSecretText(err.Error(), secrets...))
		}
		if obj, ok := decoded.(map[string]any); ok {
			bodyMap = obj
		} else {
			bodyMap["data"] = decoded
		}
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "set-cookie" || lk == "x-api-key" {
			respHeaders[lk] = "[REDACTED]"
		} else if len(vals) > 0 {
			respHeaders[lk] = ScrubSecretText(vals[0], secrets...)
		}
	}

	tlsVer := "unknown"
	if resp.TLS != nil && resp.TLS.Version == tls.VersionTLS13 {
		tlsVer = "TLSv1.3"
	}

	return &FleetResponse{
		StatusCode: resp.StatusCode,
		URL:        parsed.String(),
		Headers:    respHeaders,
		Body:       bodyMap,
		TLSVersion: tlsVer,
	}, nil
}

// CollectObservation converts a FleetResponse into a validated user_data v1 observation.
func (r *FleetResponse) CollectObservation(sourceID, deviceID string) (map[string]any, error) {
	if r == nil {
		return nil, newCollectorError("UNAVAILABLE", "nil FleetResponse")
	}
	sanitized := scrubMapSecrets(r.Body)
	norm := map[string]any{
		"source_family": "fleet",
		"tls_version":   r.TLSVersion,
		"http_status":   r.StatusCode,
	}
	if hosts, ok := sanitized["hosts"].([]any); ok {
		norm["host_count"] = len(hosts)
	}
	if hostObj, ok := sanitized["host"].(map[string]any); ok {
		if uuidVal, ok := hostObj["uuid"].(string); ok {
			norm["host_uuid"] = uuidVal
		}
		if platformVal, ok := hostObj["platform"].(string); ok {
			norm["platform"] = platformVal
		}
	}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	return BuildObservationEnvelope(
		sourceID,
		deviceID,
		"fleet:enrolled-host",
		"",
		nowTS,
		sanitized,
		norm,
		"observed",
		[]string{"fleet_tls13_get"},
	)
}

func scrubMapSecrets(src map[string]any) map[string]any {
	sensitive := map[string]bool{
		"authorization":   true,
		"bearer":          true,
		"token":           true,
		"api_token":       true,
		"access_token":    true,
		"refresh_token":   true,
		"api_key":         true,
		"apikey":          true,
		"secret":          true,
		"client_secret":   true,
		"enroll_secret":   true,
		"enroll_secrets":  true,
		"password":        true,
		"private_key":     true,
		"hardware_serial": true,
		"board_serial":    true,
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		if sensitive[strings.ToLower(k)] {
			continue
		}
		out[k] = scrubValueSecrets(v)
	}
	return out
}

// scrubValueSecrets scrubs maps at any depth, including maps inside arrays
// nested in other arrays.
func scrubValueSecrets(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return scrubMapSecrets(typed)
	case []any:
		arr := make([]any, 0, len(typed))
		for _, item := range typed {
			arr = append(arr, scrubValueSecrets(item))
		}
		return arr
	default:
		return v
	}
}

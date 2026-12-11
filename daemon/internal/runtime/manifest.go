package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	RuntimeVersionStr = "1.0.0"

	MaxCPUPercent       = 25
	MaxMemoryMB         = 512
	MaxExecutionSeconds = 120
	MinPayloadBytes     = 1024
	MaxPayloadBytes     = 10 * 1024 * 1024
)

var (
	runtimeVersion = [3]int{1, 0, 0}

	pluginIDRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{2,63}$`)
	semverRe     = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)
	sha256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	entrypointRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.]*:[a-zA-Z_][a-zA-Z0-9_]*$`)

	supportedContractVersions = map[string]bool{"1.0.0": true}
	allowedAdapterKinds       = map[string]bool{"passive_discovery": true}
	allowedSourceFamilies     = map[string]bool{
		"boinc":         true,
		"foldingathome": true,
		"fleet":         true,
		"osquery":       true,
		"android":       true,
		"apple_mdm":     true,
		"snmp":          true,
		"synthetic":     true,
	}
	allowedReadDomains = map[string]bool{
		"host":               true,
		"cpu":                true,
		"gpu":                true,
		"memory":             true,
		"storage":            true,
		"network":            true,
		"os":                 true,
		"software":           true,
		"capability":         true,
		"benchmark_existing": true,
		"resource_metadata":  true,
	}
	allowedTargetCollections = map[string]bool{"user_data": true}
	allowedProcessIsolations = map[string]bool{
		"subprocess_sandbox": true,
		"container_sandbox":  true,
		"os_sandbox":         true,
	}
	allowedNetworkEgress = map[string]bool{
		"local_loopback_only":       true,
		"deny_except_control_plane": true,
	}
	allowedFSAccess = map[string]bool{
		"read_only_allowlist": true,
		"none":                true,
	}
	allowedSignatureAlgorithms = map[string]bool{
		"ed25519":    true,
		"ecdsa-p256": true,
	}

	requiredTopLevelKeys = []string{
		"plugin_id",
		"name",
		"version",
		"contract_version",
		"min_runtime_version",
		"adapter_kind",
		"source_family",
		"entrypoint",
		"capabilities",
		"permissions",
		"isolation",
	}
	allTopLevelKeys = map[string]bool{
		"plugin_id":           true,
		"name":                true,
		"version":             true,
		"contract_version":    true,
		"min_runtime_version": true,
		"adapter_kind":        true,
		"source_family":       true,
		"entrypoint":          true,
		"capabilities":        true,
		"permissions":         true,
		"isolation":           true,
		"max_runtime_version": true,
		"description":         true,
		"signature":           true,
		"upstream_pin":        true,
	}
)

// ContractError represents a fail-closed contract validation or guard denial.
type ContractError struct {
	Code    string `json:"code"`
	Message string `json:"reason"`
	Field   string `json:"field,omitempty"`
}

func (e *ContractError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("[%s] %s (field: %s)", e.Code, e.Message, e.Field)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func newContractError(code, message, field string) *ContractError {
	return &ContractError{Code: code, Message: message, Field: field}
}

// ResourceBudget holds bounded execution limits for a passive collector plugin.
type ResourceBudget struct {
	MaxCPUPercent       int `json:"max_cpu_percent"`
	MaxMemoryMB         int `json:"max_memory_mb"`
	MaxExecutionSeconds int `json:"max_execution_seconds"`
	MaxPayloadBytes     int `json:"max_payload_bytes"`
}

// IsolationPolicy defines sandboxing and egress restrictions.
type IsolationPolicy struct {
	ProcessIsolation string         `json:"process_isolation"`
	NetworkEgress    string         `json:"network_egress"`
	FilesystemAccess string         `json:"filesystem_access"`
	AllowedReadPaths []string       `json:"allowed_read_paths"`
	ResourceBudget   ResourceBudget `json:"resource_budget"`
}

// PluginManifest is the validated immutable descriptor for a passive collector plugin.
type PluginManifest struct {
	PluginID           string            `json:"plugin_id"`
	Name               string            `json:"name"`
	Version            string            `json:"version"`
	ContractVersion    string            `json:"contract_version"`
	MinRuntimeVersion  string            `json:"min_runtime_version"`
	MaxRuntimeVersion  string            `json:"max_runtime_version,omitempty"`
	AdapterKind        string            `json:"adapter_kind"`
	SourceFamily       string            `json:"source_family"`
	Entrypoint         string            `json:"entrypoint"`
	ReadDomains        []string          `json:"read_domains"`
	TargetCollections  []string          `json:"target_collections"`
	DeclaredUnknowns   bool              `json:"declared_unknowns"`
	Permissions        []string          `json:"permissions"`
	ImplicitEnrollment bool              `json:"implicit_enrollment"`
	RemoteExecution    bool              `json:"remote_execution"`
	WorkloadStart      bool              `json:"workload_start"`
	Isolation          IsolationPolicy   `json:"isolation"`
	Signature          map[string]string `json:"signature,omitempty"`
	UpstreamPin        string            `json:"upstream_pin,omitempty"`
}

// decodeJSONObject parses raw JSON using UseNumber to preserve integer vs float fidelity.
func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	// Only whitespace may follow the object. Any other byte, whether a second
	// JSON value or invalid JSON, makes Token return something other than io.EOF.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func parseSemver(value any, field string) ([3]int, error) {
	s, ok := value.(string)
	if !ok || !semverRe.MatchString(s) {
		return [3]int{}, newContractError(
			"INVALID_SEMVER",
			fmt.Sprintf("Expected strict MAJOR.MINOR.PATCH version string, got %v", value),
			field,
		)
	}
	parts := strings.Split(s, ".")
	var ver [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return [3]int{}, newContractError("INVALID_SEMVER", "Invalid semver component", field)
		}
		ver[i] = n
	}
	return ver, nil
}

func compareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func requireNonEmptyStr(m map[string]any, key, prefix string) (string, error) {
	field := prefix + key
	val, exists := m[key]
	if !exists {
		return "", newContractError("MISSING_OR_INVALID_STRING", field+" must be a non-empty string", field)
	}
	s, ok := val.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", newContractError("MISSING_OR_INVALID_STRING", field+" must be a non-empty string", field)
	}
	return s, nil
}

func requireObject(m map[string]any, key, prefix string) (map[string]any, error) {
	field := prefix + key
	val, exists := m[key]
	if !exists {
		return nil, newContractError("MISSING_OR_INVALID_OBJECT", field+" must be a JSON object", field)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, newContractError("MISSING_OR_INVALID_OBJECT", field+" must be a JSON object", field)
	}
	return obj, nil
}

func requireStrList(m map[string]any, key, prefix string, allowEmpty bool) ([]string, error) {
	field := prefix + key
	val, exists := m[key]
	if !exists {
		return nil, newContractError("INVALID_STRING_LIST", field+" must be a list of non-empty strings", field)
	}
	items, ok := val.([]any)
	if !ok {
		return nil, newContractError("INVALID_STRING_LIST", field+" must be a list of non-empty strings", field)
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		s, isStr := item.(string)
		if !isStr || strings.TrimSpace(s) == "" {
			return nil, newContractError("INVALID_STRING_LIST", field+" must be a list of non-empty strings", field)
		}
		if seen[s] {
			return nil, newContractError("DUPLICATE_LIST_ITEMS", field+" must not contain duplicates", field)
		}
		seen[s] = true
		out = append(out, s)
	}
	if !allowEmpty && len(out) == 0 {
		return nil, newContractError("EMPTY_STRING_LIST", field+" must not be empty", field)
	}
	return out, nil
}

func requireBoundedInt(m map[string]any, key string, minimum, maximum int, prefix string) (int, error) {
	field := prefix + key
	val, exists := m[key]
	if !exists {
		return 0, newContractError("INVALID_BUDGET_TYPE", field+" must be an integer", field)
	}
	num, ok := val.(json.Number)
	if !ok {
		return 0, newContractError("INVALID_BUDGET_TYPE", field+" must be an integer", field)
	}
	raw := num.String()
	if strings.ContainsAny(raw, ".eE") {
		return 0, newContractError("INVALID_BUDGET_TYPE", field+" must be an integer", field)
	}
	iv, err := strconv.Atoi(raw)
	if err != nil {
		return 0, newContractError("INVALID_BUDGET_TYPE", field+" must be an integer", field)
	}
	if iv < minimum || iv > maximum {
		return 0, newContractError(
			"BUDGET_OUT_OF_BOUNDS",
			fmt.Sprintf("%s=%d is outside allowed passive bounds [%d, %d]", field, iv, minimum, maximum),
			field,
		)
	}
	return iv, nil
}

// ValidateManifestBytes parses raw JSON bytes and enforces manifest schema and passive guards.
func ValidateManifestBytes(rawBytes []byte) (*PluginManifest, error) {
	obj, err := decodeJSONObject(rawBytes)
	if err != nil {
		return nil, newContractError("INVALID_MANIFEST_ROOT", "Manifest must be a JSON object", "")
	}
	return ValidateManifestMap(obj)
}

// ValidateManifestMap validates a decoded manifest JSON object and applies passive permission guards.
func ValidateManifestMap(raw map[string]any) (*PluginManifest, error) {
	if raw == nil {
		return nil, newContractError("INVALID_MANIFEST_ROOT", "Manifest must be a JSON object", "")
	}

	var unknown []string
	for k := range raw {
		if !allTopLevelKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, newContractError(
			"UNKNOWN_MANIFEST_FIELDS",
			"Unsupported top-level fields: "+strings.Join(unknown, ", "),
			unknown[0],
		)
	}

	var missing []string
	for _, k := range requiredTopLevelKeys {
		if _, exists := raw[k]; !exists {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, newContractError(
			"MISSING_REQUIRED_FIELDS",
			"Missing required manifest fields: "+strings.Join(missing, ", "),
			missing[0],
		)
	}

	pluginID, err := requireNonEmptyStr(raw, "plugin_id", "")
	if err != nil {
		return nil, err
	}
	if !pluginIDRe.MatchString(pluginID) {
		return nil, newContractError(
			"INVALID_PLUGIN_ID",
			"plugin_id must be 3-64 chars of lowercase letters, digits, and hyphens starting with a letter",
			"plugin_id",
		)
	}

	name, err := requireNonEmptyStr(raw, "name", "")
	if err != nil {
		return nil, err
	}

	version, err := requireNonEmptyStr(raw, "version", "")
	if err != nil {
		return nil, err
	}
	if _, err := parseSemver(version, "version"); err != nil {
		return nil, err
	}

	contractVersion, err := requireNonEmptyStr(raw, "contract_version", "")
	if err != nil {
		return nil, err
	}
	if _, err := parseSemver(contractVersion, "contract_version"); err != nil {
		return nil, err
	}
	if !supportedContractVersions[contractVersion] {
		return nil, newContractError(
			"UNSUPPORTED_CONTRACT_VERSION",
			fmt.Sprintf("contract_version %q is not supported; expected 1.0.0", contractVersion),
			"contract_version",
		)
	}

	minRuntimeStr, err := requireNonEmptyStr(raw, "min_runtime_version", "")
	if err != nil {
		return nil, err
	}
	minRuntime, err := parseSemver(minRuntimeStr, "min_runtime_version")
	if err != nil {
		return nil, err
	}
	if minRuntime[0] != runtimeVersion[0] || compareSemver(minRuntime, runtimeVersion) > 0 {
		return nil, newContractError(
			"MIN_RUNTIME_VERSION_MISMATCH",
			fmt.Sprintf("min_runtime_version %s is incompatible with runtime %s", minRuntimeStr, RuntimeVersionStr),
			"min_runtime_version",
		)
	}

	var maxRuntimeStr string
	if maxVal, exists := raw["max_runtime_version"]; exists && maxVal != nil {
		maxRuntimeStr, err = requireNonEmptyStr(raw, "max_runtime_version", "")
		if err != nil {
			return nil, err
		}
		maxRuntime, err := parseSemver(maxRuntimeStr, "max_runtime_version")
		if err != nil {
			return nil, err
		}
		if compareSemver(maxRuntime, minRuntime) < 0 {
			return nil, newContractError(
				"INVALID_VERSION_RANGE",
				"max_runtime_version cannot be lower than min_runtime_version",
				"max_runtime_version",
			)
		}
		if compareSemver(runtimeVersion, maxRuntime) > 0 {
			return nil, newContractError(
				"MAX_RUNTIME_VERSION_MISMATCH",
				fmt.Sprintf("runtime %s exceeds max_runtime_version %s", RuntimeVersionStr, maxRuntimeStr),
				"max_runtime_version",
			)
		}
	}

	adapterKind, err := requireNonEmptyStr(raw, "adapter_kind", "")
	if err != nil {
		return nil, err
	}
	if !allowedAdapterKinds[adapterKind] {
		return nil, newContractError(
			"UNSUPPORTED_ADAPTER_KIND",
			fmt.Sprintf("adapter_kind %q is not passive_discovery", adapterKind),
			"adapter_kind",
		)
	}

	sourceFamily, err := requireNonEmptyStr(raw, "source_family", "")
	if err != nil {
		return nil, err
	}
	if !allowedSourceFamilies[sourceFamily] {
		return nil, newContractError(
			"UNSUPPORTED_SOURCE_FAMILY",
			fmt.Sprintf("source_family %q is unsupported", sourceFamily),
			"source_family",
		)
	}

	entrypoint, err := requireNonEmptyStr(raw, "entrypoint", "")
	if err != nil {
		return nil, err
	}
	if !entrypointRe.MatchString(entrypoint) {
		return nil, newContractError(
			"INVALID_ENTRYPOINT",
			"entrypoint must use 'package.module:Symbol' syntax without shell or URL characters",
			"entrypoint",
		)
	}

	capabilities, err := requireObject(raw, "capabilities", "")
	if err != nil {
		return nil, err
	}
	readDomains, err := requireStrList(capabilities, "read_domains", "capabilities.", false)
	if err != nil {
		return nil, err
	}
	var invalidDomains []string
	for _, d := range readDomains {
		if !allowedReadDomains[d] {
			invalidDomains = append(invalidDomains, d)
		}
	}
	if len(invalidDomains) > 0 {
		sort.Strings(invalidDomains)
		return nil, newContractError(
			"UNSUPPORTED_READ_DOMAIN",
			"Unsupported read domains: "+strings.Join(invalidDomains, ", "),
			"capabilities.read_domains",
		)
	}

	targetCollections, err := requireStrList(capabilities, "target_collections", "capabilities.", false)
	if err != nil {
		return nil, err
	}
	var invalidCollections []string
	for _, c := range targetCollections {
		if !allowedTargetCollections[c] {
			invalidCollections = append(invalidCollections, c)
		}
	}
	if len(invalidCollections) > 0 {
		sort.Strings(invalidCollections)
		return nil, newContractError(
			"FORBIDDEN_TARGET_COLLECTION",
			"Passive collectors may only target user_data, got: "+strings.Join(invalidCollections, ", "),
			"capabilities.target_collections",
		)
	}

	declaredUnknownsVal, ok := capabilities["declared_unknowns"].(bool)
	if !ok || !declaredUnknownsVal {
		return nil, newContractError(
			"DECLARED_UNKNOWNS_REQUIRED",
			"capabilities.declared_unknowns must be true so unavailable fields remain unknown",
			"capabilities.declared_unknowns",
		)
	}

	permissionsObj, err := requireObject(raw, "permissions", "")
	if err != nil {
		return nil, err
	}
	allowedPerms, err := requireStrList(permissionsObj, "allowed", "permissions.", false)
	if err != nil {
		return nil, err
	}

	boolFlags := map[string]bool{
		"implicit_enrollment": false,
		"remote_execution":    false,
		"workload_start":      false,
	}
	for flagName := range boolFlags {
		if v, exists := permissionsObj[flagName]; exists {
			b, isBool := v.(bool)
			if !isBool {
				return nil, newContractError(
					"INVALID_PERMISSION_FLAG",
					fmt.Sprintf("permissions.%s must be a boolean", flagName),
					"permissions."+flagName,
				)
			}
			boolFlags[flagName] = b
		}
	}

	isolationObj, err := requireObject(raw, "isolation", "")
	if err != nil {
		return nil, err
	}
	processIsolation, err := requireNonEmptyStr(isolationObj, "process_isolation", "isolation.")
	if err != nil {
		return nil, err
	}
	if !allowedProcessIsolations[processIsolation] {
		return nil, newContractError(
			"UNSAFE_PROCESS_ISOLATION",
			fmt.Sprintf("isolation.process_isolation %q is not allowed", processIsolation),
			"isolation.process_isolation",
		)
	}

	networkEgress, err := requireNonEmptyStr(isolationObj, "network_egress", "isolation.")
	if err != nil {
		return nil, err
	}
	if !allowedNetworkEgress[networkEgress] {
		return nil, newContractError(
			"UNSAFE_NETWORK_EGRESS",
			fmt.Sprintf("isolation.network_egress %q is not allowed", networkEgress),
			"isolation.network_egress",
		)
	}

	filesystemAccess, err := requireNonEmptyStr(isolationObj, "filesystem_access", "isolation.")
	if err != nil {
		return nil, err
	}
	if !allowedFSAccess[filesystemAccess] {
		return nil, newContractError(
			"UNSAFE_FILESYSTEM_ACCESS",
			fmt.Sprintf("isolation.filesystem_access %q is not allowed", filesystemAccess),
			"isolation.filesystem_access",
		)
	}

	var allowedReadPaths []string
	if _, hasPaths := isolationObj["allowed_read_paths"]; hasPaths {
		allowedReadPaths, err = requireStrList(isolationObj, "allowed_read_paths", "isolation.", true)
		if err != nil {
			return nil, err
		}
		for _, p := range allowedReadPaths {
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					return nil, newContractError(
						"PATH_TRAVERSAL_DISALLOWED",
						fmt.Sprintf("allowed_read_paths entry %q must not contain '..'", p),
						"isolation.allowed_read_paths",
					)
				}
			}
		}
	}

	budgetObj, err := requireObject(isolationObj, "resource_budget", "isolation.")
	if err != nil {
		return nil, err
	}
	maxCPU, err := requireBoundedInt(budgetObj, "max_cpu_percent", 1, MaxCPUPercent, "isolation.resource_budget.")
	if err != nil {
		return nil, err
	}
	maxMem, err := requireBoundedInt(budgetObj, "max_memory_mb", 16, MaxMemoryMB, "isolation.resource_budget.")
	if err != nil {
		return nil, err
	}
	maxExec, err := requireBoundedInt(budgetObj, "max_execution_seconds", 1, MaxExecutionSeconds, "isolation.resource_budget.")
	if err != nil {
		return nil, err
	}
	maxPayload, err := requireBoundedInt(budgetObj, "max_payload_bytes", MinPayloadBytes, MaxPayloadBytes, "isolation.resource_budget.")
	if err != nil {
		return nil, err
	}

	var signature map[string]string
	if sigVal, exists := raw["signature"]; exists && sigVal != nil {
		sigObj, err := requireObject(raw, "signature", "")
		if err != nil {
			return nil, err
		}
		alg, err := requireNonEmptyStr(sigObj, "algorithm", "signature.")
		if err != nil {
			return nil, err
		}
		keyID, err := requireNonEmptyStr(sigObj, "key_id", "signature.")
		if err != nil {
			return nil, err
		}
		digest, err := requireNonEmptyStr(sigObj, "digest_sha256", "signature.")
		if err != nil {
			return nil, err
		}
		if !allowedSignatureAlgorithms[alg] {
			return nil, newContractError(
				"UNSUPPORTED_SIGNATURE_ALGORITHM",
				fmt.Sprintf("signature.algorithm %q is unsupported", alg),
				"signature.algorithm",
			)
		}
		if !sha256Re.MatchString(digest) {
			return nil, newContractError(
				"INVALID_SIGNATURE_DIGEST",
				"signature.digest_sha256 must be 64 lowercase hex characters",
				"signature.digest_sha256",
			)
		}
		signature = map[string]string{
			"algorithm":     alg,
			"key_id":        keyID,
			"digest_sha256": digest,
		}
	}

	var upstreamPin string
	if pinVal, exists := raw["upstream_pin"]; exists && pinVal != nil {
		upstreamPin, err = requireNonEmptyStr(raw, "upstream_pin", "")
		if err != nil {
			return nil, err
		}
	}

	manifest := &PluginManifest{
		PluginID:           pluginID,
		Name:               name,
		Version:            version,
		ContractVersion:    contractVersion,
		MinRuntimeVersion:  minRuntimeStr,
		MaxRuntimeVersion:  maxRuntimeStr,
		AdapterKind:        adapterKind,
		SourceFamily:       sourceFamily,
		Entrypoint:         entrypoint,
		ReadDomains:        readDomains,
		TargetCollections:  targetCollections,
		DeclaredUnknowns:   true,
		Permissions:        allowedPerms,
		ImplicitEnrollment: boolFlags["implicit_enrollment"],
		RemoteExecution:    boolFlags["remote_execution"],
		WorkloadStart:      boolFlags["workload_start"],
		Isolation: IsolationPolicy{
			ProcessIsolation: processIsolation,
			NetworkEgress:    networkEgress,
			FilesystemAccess: filesystemAccess,
			AllowedReadPaths: allowedReadPaths,
			ResourceBudget: ResourceBudget{
				MaxCPUPercent:       maxCPU,
				MaxMemoryMB:         maxMem,
				MaxExecutionSeconds: maxExec,
				MaxPayloadBytes:     maxPayload,
			},
		},
		Signature:   signature,
		UpstreamPin: upstreamPin,
	}

	if err := GuardManifestPermissions(manifest); err != nil {
		return nil, err
	}
	return manifest, nil
}

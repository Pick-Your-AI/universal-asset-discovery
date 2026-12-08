package collectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// OsqueryMaxRows caps projected rows per query at 1000.
	OsqueryMaxRows = 1000
	// OsqueryMaxOutputBytes caps raw osqueryi --json stdout at 2 MiB.
	OsqueryMaxOutputBytes = 2 * 1024 * 1024
)

// OsqueryTablePolicy defines allowlisted platforms, columns, and restricted columns per table.
type OsqueryTablePolicy struct {
	Table      string
	Platforms  map[string]bool
	Columns    map[string]bool
	Restricted map[string]bool
}

// OsqueryTablePolicies mirrors collectors/osquery/osquery-integration/osquery_policy.py.
var OsqueryTablePolicies = map[string]OsqueryTablePolicy{
	"system_info": {
		Table:     "system_info",
		Platforms: map[string]bool{"linux": true, "macos": true, "windows": true},
		Columns: toSet(
			"hostname", "uuid", "cpu_type", "cpu_subtype", "cpu_brand",
			"cpu_physical_cores", "cpu_logical_cores", "cpu_sockets", "cpu_microcode",
			"physical_memory", "hardware_vendor", "hardware_model", "hardware_version",
			"board_vendor", "board_model", "board_version", "computer_name", "local_hostname",
		),
		Restricted: toSet("hardware_serial", "board_serial"),
	},
	"cpu_info": {
		Table:     "cpu_info",
		Platforms: map[string]bool{"linux": true, "macos": true, "windows": true},
		Columns: toSet(
			"device_id", "model", "manufacturer", "processor_type",
			"number_of_cores", "logical_processors", "address_width",
			"max_clock_speed", "socket_designation",
		),
		Restricted: map[string]bool{},
	},
	"pci_devices": {
		Table:     "pci_devices",
		Platforms: map[string]bool{"linux": true, "macos": true},
		Columns: toSet(
			"pci_slot", "pci_class", "driver", "vendor", "vendor_id", "model", "model_id",
			"pci_class_id", "pci_subclass_id", "pci_subclass",
			"subsystem_vendor_id", "subsystem_vendor", "subsystem_model_id", "subsystem_model",
		),
		Restricted: map[string]bool{},
	},
	"deb_packages": {
		Table:      "deb_packages",
		Platforms:  map[string]bool{"linux": true},
		Columns:    toSet("name", "version", "source", "size", "arch", "revision", "status"),
		Restricted: map[string]bool{},
	},
	"rpm_packages": {
		Table:      "rpm_packages",
		Platforms:  map[string]bool{"linux": true},
		Columns:    toSet("name", "version", "release", "source", "size", "arch", "epoch", "install_time", "vendor"),
		Restricted: map[string]bool{},
	},
	"apps": {
		Table:     "apps",
		Platforms: map[string]bool{"macos": true},
		Columns: toSet(
			"name", "path", "bundle_executable", "bundle_identifier", "bundle_name",
			"bundle_short_version", "bundle_version", "bundle_package_type",
			"display_name", "minimum_system_version", "category", "development_region",
		),
		Restricted: toSet("environment"),
	},
	"programs": {
		Table:     "programs",
		Platforms: map[string]bool{"windows": true},
		Columns: toSet(
			"name", "version", "install_location", "install_source",
			"language", "publisher", "install_date",
		),
		Restricted: toSet("identifying_number", "uninstall_string"),
	},
}

// OsqueryDeferredTables are privileged or out-of-scope tables always refused.
var OsqueryDeferredTables = map[string]string{
	"alf":             "privileged macOS firewall state, outside inventory scope",
	"listening_ports": "process attribution needs root or SYSTEM",
	"processes":       "privileged and outside static inventory scope",
	"suid_bin":        "privileged file scan, outside inventory scope",
}

var (
	osquerySelectRe = regexp.MustCompile(`(?is)^SELECT\s+(.+?)\s+FROM\s+([a-z_][a-z0-9_]*)(?:\s+LIMIT\s+([0-9]+))?$`)
	osqueryColRe    = regexp.MustCompile(`(?i)^(?:[a-z_][a-z0-9_]*\.)?([a-z_][a-z0-9_]*)$`)
	osquerySelectKw = regexp.MustCompile(`(?i)\bSELECT\b`)

	osqueryForbiddenKeywords = []string{
		"UNION", "INTERSECT", "EXCEPT", "JOIN",
		"PRAGMA", "ATTACH", "DETACH",
		"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "REPLACE", "VACUUM",
		"LOAD_EXTENSION", "INTO", "OUTFILE", "WITH",
	}
	osqueryForbiddenKeywordRes = buildKeywordRegexes(osqueryForbiddenKeywords)
)

func toSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func buildKeywordRegexes(keywords []string) map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(keywords))
	for _, kw := range keywords {
		out[kw] = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(kw) + `\b`)
	}
	return out
}

// OsqueryQueryDecision is the fail-closed SQL policy decision for one candidate query.
type OsqueryQueryDecision struct {
	Allowed bool     `json:"allowed"`
	Code    string   `json:"code"`
	Reason  string   `json:"reason"`
	Table   string   `json:"table,omitempty"`
	Columns []string `json:"columns,omitempty"`
}

// EvaluateOsquerySQL validates a candidate read-only SQL query against the strict allowlist.
func EvaluateOsquerySQL(rawSQL, targetOS string) OsqueryQueryDecision {
	if strings.TrimSpace(rawSQL) == "" {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "query must be a non-empty string"}
	}
	if strings.ContainsRune(rawSQL, '\x00') {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "query contains a NUL byte"}
	}
	if strings.Contains(rawSQL, "--") || strings.Contains(rawSQL, "/*") || strings.Contains(rawSQL, "*/") {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "SQL comments are not allowed"}
	}

	stmt := strings.TrimSpace(rawSQL)
	if strings.HasSuffix(stmt, ";") {
		stmt = strings.TrimSpace(strings.TrimSuffix(stmt, ";"))
	}
	if strings.Contains(stmt, ";") {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "exactly one statement is allowed"}
	}

	for _, kw := range osqueryForbiddenKeywords {
		if osqueryForbiddenKeywordRes[kw].MatchString(stmt) {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_QUERY_SHAPE",
				Reason:  fmt.Sprintf("forbidden SQL keyword %s is not allowed", kw),
			}
		}
	}
	if len(osquerySelectKw.FindAllStringIndex(stmt, -1)) != 1 {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "exactly one SELECT is allowed"}
	}

	m := osquerySelectRe.FindStringSubmatch(stmt)
	if m == nil {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Reason: "expected SELECT <columns> FROM <table> [LIMIT n]"}
	}
	colsRaw := m[1]
	table := strings.ToLower(m[2])
	limitStr := m[3]

	if reason, deferred := OsqueryDeferredTables[table]; deferred {
		return OsqueryQueryDecision{
			Allowed: false,
			Code:    "NOT_COLLECTED",
			Table:   table,
			Reason:  fmt.Sprintf("table %q is deferred: %s", table, reason),
		}
	}
	policy, ok := OsqueryTablePolicies[table]
	if !ok {
		return OsqueryQueryDecision{
			Allowed: false,
			Code:    "REJECTED_QUERY_SHAPE",
			Table:   table,
			Reason:  fmt.Sprintf("table %q is not in the allowlist", table),
		}
	}

	if strings.TrimSpace(targetOS) != "" {
		osLower := strings.ToLower(strings.TrimSpace(targetOS))
		if osLower != "linux" && osLower != "macos" && osLower != "windows" {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "NOT_YET_VERIFIED",
				Table:   table,
				Reason:  fmt.Sprintf("operating system %q is not verified for osquery", targetOS),
			}
		}
		if !policy.Platforms[osLower] {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "UNSUPPORTED_FOR_OS",
				Table:   table,
				Reason:  fmt.Sprintf("table %q is not supported on OS %q", table, osLower),
			}
		}
	}

	if limitStr != "" {
		lim, err := strconv.Atoi(limitStr)
		if err != nil || lim < 1 || lim > OsqueryMaxRows {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_QUERY_SHAPE",
				Table:   table,
				Reason:  fmt.Sprintf("LIMIT %q must be between 1 and %d", limitStr, OsqueryMaxRows),
			}
		}
	}

	parts := strings.Split(colsRaw, ",")
	columns := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		cm := osqueryColRe.FindStringSubmatch(strings.TrimSpace(p))
		if cm == nil {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_QUERY_SHAPE",
				Table:   table,
				Reason:  "each projected column must be a bare allowlisted column name",
			}
		}
		col := strings.ToLower(cm[1])
		if seen[col] {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_QUERY_SHAPE",
				Table:   table,
				Reason:  fmt.Sprintf("column %q is selected twice", col),
			}
		}
		seen[col] = true
		if policy.Restricted[col] {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_RESTRICTED_COLUMN",
				Table:   table,
				Reason:  fmt.Sprintf("column %q is restricted and is never collected", col),
			}
		}
		if !policy.Columns[col] {
			return OsqueryQueryDecision{
				Allowed: false,
				Code:    "REJECTED_QUERY_SHAPE",
				Table:   table,
				Reason:  fmt.Sprintf("column %q is not in allowlist for table %q", col, table),
			}
		}
		columns = append(columns, col)
	}
	if len(columns) == 0 {
		return OsqueryQueryDecision{Allowed: false, Code: "REJECTED_QUERY_SHAPE", Table: table, Reason: "at least one column is required"}
	}

	return OsqueryQueryDecision{
		Allowed: true,
		Code:    "ACCEPTED",
		Reason:  "approved read-only statement",
		Table:   table,
		Columns: columns,
	}
}

// CommandRunner executes osqueryi (or a test stub) and returns stdout bytes.
type CommandRunner func(ctx context.Context, binary string, args ...string) ([]byte, error)

// DefaultOsqueryRunner invokes osqueryi with bounded output.
func DefaultOsqueryRunner(ctx context.Context, binary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("osqueryi execution failed: %s", msg)
	}
	if stdout.Len() > OsqueryMaxOutputBytes {
		return nil, newCollectorError("PAYLOAD_TOO_LARGE", "osqueryi output exceeded 2 MiB ceiling")
	}
	return stdout.Bytes(), nil
}

// OsqueryResult holds projected read-only rows and emitted user_data observations.
type OsqueryResult struct {
	Table          string           `json:"table"`
	Columns        []string         `json:"columns"`
	Rows           []map[string]any `json:"rows"`
	DroppedColumns []string         `json:"dropped_columns"`
	Partial        bool             `json:"partial"`
	Observations   []map[string]any `json:"observations,omitempty"`
}

// OsqueryConfig configures the allowlisted osqueryi --json runner.
type OsqueryConfig struct {
	Binary   string
	TargetOS string
	Timeout  time.Duration
	Runner   CommandRunner
}

// OsqueryRunner validates SQL queries pre-execution, runs osqueryi --json, and projects user_data observations.
type OsqueryRunner struct {
	binary   string
	targetOS string
	timeout  time.Duration
	runner   CommandRunner
}

// NewOsqueryRunner creates a bounded, allowlist-enforcing OsqueryRunner.
func NewOsqueryRunner(cfg OsqueryConfig) *OsqueryRunner {
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = "osqueryi"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runner := cfg.Runner
	if runner == nil {
		runner = DefaultOsqueryRunner
	}
	return &OsqueryRunner{
		binary:   bin,
		targetOS: strings.TrimSpace(cfg.TargetOS),
		timeout:  timeout,
		runner:   runner,
	}
}

// ParseOsqueryJSON parses osqueryi --json array output and projects only allowlisted columns.
func ParseOsqueryJSON(decision OsqueryQueryDecision, rawJSON []byte, sourceID, deviceID string) (*OsqueryResult, error) {
	if !decision.Allowed {
		return nil, newCollectorError(decision.Code, decision.Reason)
	}
	if len(rawJSON) > OsqueryMaxOutputBytes {
		return nil, newCollectorError("PAYLOAD_TOO_LARGE", "osqueryi JSON output exceeded 2 MiB")
	}

	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, newCollectorError("MALFORMED_OUTPUT", fmt.Sprintf("invalid osquery JSON: %v", err))
	}
	rawRows, ok := parsed.([]any)
	if !ok {
		return nil, newCollectorError("MALFORMED_OUTPUT", "osqueryi --json output must be a JSON array")
	}

	policy := OsqueryTablePolicies[decision.Table]
	selected := make(map[string]bool, len(decision.Columns))
	for _, c := range decision.Columns {
		selected[c] = true
	}

	projectedRows := make([]map[string]any, 0, len(rawRows))
	droppedSet := make(map[string]bool)
	reasonsSet := make(map[string]bool)

	for idx, item := range rawRows {
		if idx >= OsqueryMaxRows {
			reasonsSet["row_limit"] = true
			break
		}
		rowMap, ok := item.(map[string]any)
		if !ok {
			return nil, newCollectorError("MALFORMED_OUTPUT", fmt.Sprintf("osquery row %d must be a JSON object", idx))
		}
		proj := make(map[string]any, len(decision.Columns))
		for _, col := range decision.Columns {
			if val, exists := rowMap[col]; exists {
				proj[col] = val
			} else {
				proj[col] = nil
				reasonsSet["missing_column:"+col] = true
			}
		}
		for k := range rowMap {
			lk := strings.ToLower(k)
			if !selected[lk] && !policy.Columns[lk] {
				droppedSet[lk] = true
				reasonsSet["dropped_column:"+lk] = true
			}
		}
		projectedRows = append(projectedRows, proj)
	}

	droppedCols := make([]string, 0, len(droppedSet))
	for c := range droppedSet {
		droppedCols = append(droppedCols, c)
	}
	sort.Strings(droppedCols)

	reasons := make([]string, 0, len(reasonsSet))
	for r := range reasonsSet {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)

	partial := len(reasons) > 0
	qualityState := "observed"
	if partial {
		qualityState = "partial"
	}

	nowTS := time.Now().UTC().Format(time.RFC3339)
	observations := make([]map[string]any, 0, len(projectedRows))
	for _, row := range projectedRows {
		canonical, _ := json.Marshal(row)
		sum := sha256.Sum256(canonical)
		srcRecID := fmt.Sprintf("osquery:%s:%s", decision.Table, hex.EncodeToString(sum[:8]))
		rawVal := map[string]any{
			"table": decision.Table,
			"row":   row,
		}
		normVal := map[string]any{
			"source_family": "osquery",
			"table":         decision.Table,
			"fields":        row,
		}
		obsReasons := reasons
		if len(obsReasons) == 0 {
			obsReasons = []string{"osquery_allowlisted_read"}
		}
		obs, err := BuildObservationEnvelope(
			sourceID,
			deviceID,
			srcRecID,
			"",
			nowTS,
			rawVal,
			normVal,
			qualityState,
			obsReasons,
		)
		if err != nil {
			return nil, err
		}
		observations = append(observations, obs)
	}

	return &OsqueryResult{
		Table:          decision.Table,
		Columns:        decision.Columns,
		Rows:           projectedRows,
		DroppedColumns: droppedCols,
		Partial:        partial,
		Observations:   observations,
	}, nil
}

// RunQuery validates the SQL statement pre-execution, invokes osqueryi --json, and returns user_data observations.
func (r *OsqueryRunner) RunQuery(ctx context.Context, rawSQL, sourceID, deviceID string) (*OsqueryResult, error) {
	decision := EvaluateOsquerySQL(rawSQL, r.targetOS)
	if !decision.Allowed {
		return nil, newCollectorError(decision.Code, decision.Reason)
	}

	runCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	out, err := r.runner(runCtx, r.binary, "--json", strings.TrimSpace(rawSQL))
	if err != nil {
		if ce, ok := err.(*CollectorError); ok {
			return nil, ce
		}
		return nil, newCollectorError("OSQUERY_EXEC_FAILED", err.Error())
	}
	return ParseOsqueryJSON(decision, out, sourceID, deviceID)
}

// RunPack executes an allowlisted pack of named SQL queries and collects all user_data observations.
func (r *OsqueryRunner) RunPack(ctx context.Context, queries map[string]string, sourceID, deviceID string) ([]*OsqueryResult, error) {
	names := make([]string, 0, len(queries))
	for name := range queries {
		names = append(names, name)
	}
	sort.Strings(names)

	results := make([]*OsqueryResult, 0, len(names))
	for _, name := range names {
		res, err := r.RunQuery(ctx, queries[name], sourceID, deviceID)
		if err != nil {
			return nil, fmt.Errorf("pack query %q rejected/failed: %w", name, err)
		}
		results = append(results, res)
	}
	return results, nil
}

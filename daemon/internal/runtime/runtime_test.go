package runtime

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func validBoincManifestJSON() []byte {
	return []byte(`{
		"plugin_id": "boinc-passive-spike",
		"name": "BOINC Passive Discovery Spike",
		"version": "0.1.0",
		"contract_version": "1.0.0",
		"min_runtime_version": "1.0.0",
		"max_runtime_version": "1.99.99",
		"adapter_kind": "passive_discovery",
		"source_family": "boinc",
		"entrypoint": "collectors.boinc.adapter:BoincPassiveAdapter",
		"capabilities": {
			"read_domains": ["host", "cpu", "gpu", "os", "capability"],
			"target_collections": ["user_data"],
			"declared_unknowns": true
		},
		"permissions": {
			"allowed": ["local_rpc_read", "telemetry_buffer_write"],
			"implicit_enrollment": false,
			"remote_execution": false,
			"workload_start": false
		},
		"isolation": {
			"process_isolation": "subprocess_sandbox",
			"network_egress": "local_loopback_only",
			"filesystem_access": "read_only_allowlist",
			"allowed_read_paths": ["/var/lib/boinc-client/gui_rpc_auth.cfg"],
			"resource_budget": {
				"max_cpu_percent": 25,
				"max_memory_mb": 512,
				"max_execution_seconds": 120,
				"max_payload_bytes": 1048576
			}
		}
	}`)
}

func validObservationMap(idx int) map[string]any {
	return map[string]any{
		"source_id":         "00000000-0000-4000-8000-000000000101",
		"source_record_id":  fmt.Sprintf("record-%04d", idx),
		"device_id":         "00000000-0000-4000-8000-000000000201",
		"observation_id":    fmt.Sprintf("00000000-0000-4000-8000-%012x", idx+1),
		"observed_at":       "2026-12-08T00:00:00Z",
		"ingested_at":       "2026-12-08T00:00:01Z",
		"collector_version": "0.1.0-spike",
		"schema_version":    "1.0.0",
		"raw_value": map[string]any{
			"p_ncpus": json.Number("8"),
			"os_name": "Linux",
		},
		"normalized_value": map[string]any{
			"field_name":       "cpu_count",
			"value":            json.Number("8"),
			"value_state":      "observed",
			"permission_state": "granted",
			"passive_only":     true,
			"compute_opt_in":   false,
		},
		"catalog_id":       nil,
		"match_confidence": nil,
	}
}

func TestValidateManifestValidAndNegativeControls(t *testing.T) {
	m, err := ValidateManifestBytes(validBoincManifestJSON())
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
	if m.PluginID != "boinc-passive-spike" {
		t.Fatalf("unexpected plugin_id: %q", m.PluginID)
	}

	mutatedCases := []struct {
		name     string
		mutate   func(map[string]any)
		wantCode string
	}{
		{
			name: "non_passive_adapter_kind",
			mutate: func(obj map[string]any) {
				obj["adapter_kind"] = "active_compute"
			},
			wantCode: "UNSUPPORTED_ADAPTER_KIND",
		},
		{
			name: "forbidden_target_collection",
			mutate: func(obj map[string]any) {
				caps := obj["capabilities"].(map[string]any)
				caps["target_collections"] = []any{"hardware_catalog"}
			},
			wantCode: "FORBIDDEN_TARGET_COLLECTION",
		},
		{
			name: "unsafe_network_egress",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				iso["network_egress"] = "unrestricted_internet"
			},
			wantCode: "UNSAFE_NETWORK_EGRESS",
		},
		{
			name: "declared_unknowns_false",
			mutate: func(obj map[string]any) {
				caps := obj["capabilities"].(map[string]any)
				caps["declared_unknowns"] = false
			},
			wantCode: "DECLARED_UNKNOWNS_REQUIRED",
		},
		{
			name: "cpu_budget_exceeded",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_cpu_percent"] = json.Number("26")
			},
			wantCode: "BUDGET_OUT_OF_BOUNDS",
		},
		{
			name: "memory_budget_exceeded",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_memory_mb"] = json.Number("513")
			},
			wantCode: "BUDGET_OUT_OF_BOUNDS",
		},
		{
			name: "exec_seconds_exceeded",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_execution_seconds"] = json.Number("121")
			},
			wantCode: "BUDGET_OUT_OF_BOUNDS",
		},
		{
			name: "payload_bytes_below_min",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_payload_bytes"] = json.Number("512")
			},
			wantCode: "BUDGET_OUT_OF_BOUNDS",
		},
		{
			name: "payload_bytes_above_max",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_payload_bytes"] = json.Number("10485761")
			},
			wantCode: "BUDGET_OUT_OF_BOUNDS",
		},
		{
			name: "forbidden_permission_daemon_control",
			mutate: func(obj map[string]any) {
				perms := obj["permissions"].(map[string]any)
				perms["allowed"] = []any{"local_rpc_read", "daemon_control"}
			},
			wantCode: "DAEMON_CONTROL_FORBIDDEN",
		},
		{
			name: "float_budget_rejected",
			mutate: func(obj map[string]any) {
				iso := obj["isolation"].(map[string]any)
				rb := iso["resource_budget"].(map[string]any)
				rb["max_cpu_percent"] = json.Number("10.5")
			},
			wantCode: "INVALID_BUDGET_TYPE",
		},
	}

	for _, tc := range mutatedCases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := decodeJSONObject(validBoincManifestJSON())
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(obj)
			_, err = ValidateManifestMap(obj)
			if err == nil {
				t.Fatalf("expected error %s, got nil", tc.wantCode)
			}
			ce, ok := err.(*ContractError)
			if !ok || ce.Code != tc.wantCode {
				t.Fatalf("expected code %s, got %v", tc.wantCode, err)
			}
		})
	}
}

func TestAuthorizeActionAndLegacyFahPortRejection(t *testing.T) {
	m, err := ValidateManifestBytes(validBoincManifestJSON())
	if err != nil {
		t.Fatal(err)
	}

	if err := GuardRuntimeAction(m, "boinc.get_host_info", "http://127.0.0.1:31416", 31416, ""); err != nil {
		t.Fatalf("expected allowlisted action to pass, got %v", err)
	}

	deniedCases := []struct {
		name          string
		action        string
		endpoint      string
		port          int
		transportMode string
		wantCode      string
	}{
		{"missing_perm", "fah.read_websocket_state", "ws://127.0.0.1:7396/api/websocket", 7396, "", "MISSING_DECLARED_PERMISSION"},
		{"unlisted", "boinc.unknown_action", "", 0, "", "UNLISTED_RUNTIME_ACTION"},
		{"fold", "fold", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"pause", "pause", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"finish", "finish", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"run_benchmarks", "boinc.run_benchmarks", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"project_attach", "boinc.project_attach", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"workload_started", "workload_started", "", 0, "", "FORBIDDEN_RUNTIME_ACTION"},
		{"legacy_fah_port", "boinc.get_host_info", "tcp://127.0.0.1:36330", 36330, "", "LEGACY_FAH_V7_PORT_FORBIDDEN"},
		{"legacy_fah_endpoint_port", "boinc.get_host_info", "ws://127.0.0.1:36330/api/websocket", 0, "", "LEGACY_FAH_V7_PORT_FORBIDDEN"},
		{"legacy_fah_mode", "boinc.get_host_info", "", 0, "legacy_v7_tcp_36330", "LEGACY_FAH_V7_PORT_FORBIDDEN"},
		{"non_loopback_egress", "boinc.get_host_info", "https://example.com:443/rpc", 443, "", "DESTINATION_NOT_ALLOWED"},
	}

	for _, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			err := GuardRuntimeAction(m, tc.action, tc.endpoint, tc.port, tc.transportMode)
			if err == nil {
				t.Fatalf("expected denial %s, got nil", tc.wantCode)
			}
			ce, ok := err.(*ContractError)
			if !ok || ce.Code != tc.wantCode {
				t.Fatalf("expected code %s, got %v", tc.wantCode, err)
			}
		})
	}
}

func TestValidateOutputAndCheckBatch(t *testing.T) {
	obs := validObservationMap(0)
	req := map[string]any{
		"target_collection": "user_data",
		"compute_opt_in":    false,
		"record":            obs,
	}
	reqBytes, _ := json.Marshal(req)
	if err := ValidateOutputRequest(reqBytes); err != nil {
		t.Fatalf("expected valid output, got %v", err)
	}

	badOptIn := map[string]any{
		"target_collection": "user_data",
		"compute_opt_in":    true,
		"record":            obs,
	}
	badOptInBytes, _ := json.Marshal(badOptIn)
	if err := ValidateOutputRequest(badOptInBytes); err == nil {
		t.Fatal("expected compute_opt_in=true to fail")
	}

	badCollection := map[string]any{
		"target_collection": "hardware_catalog",
		"compute_opt_in":    false,
		"record":            obs,
	}
	badCollBytes, _ := json.Marshal(badCollection)
	if err := ValidateOutputRequest(badCollBytes); err == nil {
		t.Fatal("expected non-user_data target_collection to fail")
	}

	// Valid batch check.
	batch := map[string]any{
		"batch_version":  "1.0.0",
		"batch_id":       "00000000-0000-4000-8000-000000000900",
		"compute_opt_in": false,
		"observations":   []any{obs},
	}
	batchBytes, _ := json.Marshal(batch)
	res, err := CheckBatchBytes(batchBytes)
	if err != nil || !res.Valid {
		t.Fatalf("expected valid batch, got res=%+v err=%v", res, err)
	}

	// Oversized record count (>500).
	many := make([]any, 501)
	for i := 0; i < 501; i++ {
		many[i] = validObservationMap(i)
	}
	tooManyBytes, _ := json.Marshal(map[string]any{
		"batch_version":  "1.0.0",
		"batch_id":       "00000000-0000-4000-8000-000000000900",
		"compute_opt_in": false,
		"observations":   many,
	})
	res, err = CheckBatchBytes(tooManyBytes)
	if err == nil || res.Code != "TOO_MANY_RECORDS" {
		t.Fatalf("expected TOO_MANY_RECORDS, got res=%+v err=%v", res, err)
	}

	// Oversized byte count (> 1,048,576 bytes).
	hugePayload := strings.Repeat("x", MaxBatchBytes+10)
	hugeBytes, _ := json.Marshal(map[string]any{
		"batch_version":  "1.0.0",
		"batch_id":       "00000000-0000-4000-8000-000000000900",
		"compute_opt_in": false,
		"observations": []any{
			func() map[string]any {
				o := validObservationMap(0)
				o["raw_value"] = map[string]any{"blob": hugePayload}
				return o
			}(),
		},
	})
	res, err = CheckBatchBytes(hugeBytes)
	if err == nil || res.Code != "BATCH_TOO_LARGE" {
		t.Fatalf("expected BATCH_TOO_LARGE, got res=%+v err=%v", res, err)
	}

	// Forbidden control keys inside nested payload.
	for _, forbiddenKey := range []string{
		"workload_started",
		"project_attach",
		"attach_project",
		"benchmark",
		"run_benchmarks",
		"workload_control",
		"control",
	} {
		o := validObservationMap(0)
		o["raw_value"] = map[string]any{"nested": map[string]any{forbiddenKey: true}}
		fkBytes, _ := json.Marshal(map[string]any{
			"batch_version":  "1.0.0",
			"batch_id":       "00000000-0000-4000-8000-000000000900",
			"compute_opt_in": false,
			"observations":   []any{o},
		})
		res, err = CheckBatchBytes(fkBytes)
		if err == nil || res.Code != "FORBIDDEN_CONTROL_KEY" {
			t.Fatalf("expected FORBIDDEN_CONTROL_KEY for %s, got res=%+v err=%v", forbiddenKey, res, err)
		}
	}
}

func TestRunValidationBenchmark500(t *testing.T) {
	res, err := RunValidationBenchmark(500)
	if err != nil {
		t.Fatalf("benchmark failed: %v", err)
	}
	if res.Count != 500 {
		t.Fatalf("expected count=500, got %d", res.Count)
	}
	if !res.WithinResourceBudget {
		t.Fatalf("benchmark exceeded passive resource budget: %+v", res)
	}
}

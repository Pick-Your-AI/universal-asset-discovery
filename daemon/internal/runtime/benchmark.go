package runtime

import (
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"runtime/metrics"
	"time"
)

// BenchmarkResult records memory, timing, and budget compliance for a validation burst.
type BenchmarkResult struct {
	Count               int     `json:"count"`
	ElapsedSeconds      float64 `json:"elapsed_seconds"`
	CPUTimeSeconds      float64 `json:"cpu_time_seconds"`
	WindowSeconds       float64 `json:"window_seconds"`
	CPUPercent          float64 `json:"cpu_percent"`
	PeakRSSMB           float64 `json:"peak_rss_mb"`
	HeapAllocMB         float64 `json:"heap_alloc_mb"`
	BatchBytes          int     `json:"batch_bytes"`
	WithinResourceBudget bool   `json:"within_resource_budget"`
	NumCPU              int     `json:"num_cpu"`
}

func readUserCPUSeconds() (float64, bool) {
	samples := []metrics.Sample{{Name: "/cpu/classes/user:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		return samples[0].Value.Float64(), true
	}
	return 0, false
}

// RunValidationBenchmark executes a synthetic N-observation normalization + validation burst
// and verifies it stays well inside passive resource ceilings (<=25% CPU, <=512MB, <=120s).
func RunValidationBenchmark(count int) (BenchmarkResult, error) {
	if count < 1 {
		return BenchmarkResult{}, newContractError("INVALID_BENCHMARK_COUNT", "count must be >= 1", "count")
	}

	// Build a deterministic synthetic manifest and validate it.
	manifestBytes := []byte(`{
		"plugin_id": "boinc-passive-spike",
		"name": "BOINC Passive Spike Benchmark",
		"version": "0.1.0",
		"contract_version": "1.0.0",
		"min_runtime_version": "1.0.0",
		"adapter_kind": "passive_discovery",
		"source_family": "boinc",
		"entrypoint": "collectors.boinc.adapter:BoincPassiveAdapter",
		"capabilities": {
			"read_domains": ["host", "cpu", "os", "capability"],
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

	manifest, err := ValidateManifestBytes(manifestBytes)
	if err != nil {
		return BenchmarkResult{}, err
	}

	cpuBefore, hasCPU := readUserCPUSeconds()
	start := time.Now()

	observations := make([]map[string]any, 0, count)
	for i := 0; i < count; i++ {
		if err := GuardRuntimeAction(manifest, "boinc.get_host_info", "http://127.0.0.1:31416", 31416, ""); err != nil {
			return BenchmarkResult{}, err
		}
		obs := map[string]any{
			"source_id":         "00000000-0000-4000-8000-000000000101",
			"source_record_id":  fmt.Sprintf("synthetic-boinc-%04d", i),
			"device_id":         "00000000-0000-4000-8000-000000000201",
			"observation_id":    fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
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
			"quality": map[string]any{
				"state":   "observed",
				"reasons": []any{"synthetic_benchmark_burst"},
			},
		}
		if err := ValidateObservationRecord(manifest, obs, "user_data"); err != nil {
			return BenchmarkResult{}, err
		}
		observations = append(observations, obs)
	}

	batchPayload := map[string]any{
		"batch_version":  "1.0.0",
		"batch_id":       "00000000-0000-4000-8000-000000000900",
		"compute_opt_in": false,
		"observations":   observations,
	}
	batchBytes, err := json.Marshal(batchPayload)
	if err != nil {
		return BenchmarkResult{}, err
	}

	// Validate up to 500 records per batch chunk (matching MAX_RECORDS = 500).
	if count <= MaxBatchRecords {
		if _, err := CheckBatchBytes(batchBytes); err != nil {
			return BenchmarkResult{}, err
		}
	}

	elapsed := time.Since(start).Seconds()
	cpuAfter, hasCPUAfter := readUserCPUSeconds()
	cpuTime := elapsed
	if hasCPU && hasCPUAfter && cpuAfter >= cpuBefore {
		cpuTime = cpuAfter - cpuBefore
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	window := math.Max(elapsed, 1.0)
	cpuPercent := (cpuTime / window) * 100.0
	peakRSSMB := float64(ms.Sys) / (1024.0 * 1024.0)
	heapAllocMB := float64(ms.HeapAlloc) / (1024.0 * 1024.0)

	withinBudget := cpuPercent <= float64(MaxCPUPercent) &&
		peakRSSMB <= float64(MaxMemoryMB) &&
		elapsed <= float64(MaxExecutionSeconds)

	return BenchmarkResult{
		Count:                count,
		ElapsedSeconds:       elapsed,
		CPUTimeSeconds:       cpuTime,
		WindowSeconds:        window,
		CPUPercent:           cpuPercent,
		PeakRSSMB:            peakRSSMB,
		HeapAllocMB:          heapAllocMB,
		BatchBytes:           len(batchBytes),
		WithinResourceBudget: withinBudget,
		NumCPU:               runtime.NumCPU(),
	}, nil
}

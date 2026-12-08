package runtime

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// FahLegacyV7Port is the retired Folding@home v7 TCP port forbidden under passive contracts.
const FahLegacyV7Port = 36330

// AllowedPassivePermissions mirrors packages/uad_runtime/guard.py.
var AllowedPassivePermissions = map[string]bool{
	"local_rpc_read":         true,
	"local_websocket_read":   true,
	"local_file_read":        true,
	"os_inventory_read":      true,
	"network_api_read":       true,
	"telemetry_buffer_write": true,
}

type forbiddenPermEntry struct {
	Code   string
	Reason string
}

// ForbiddenPermissions maps disallowed capability tokens to deterministic denial codes.
var ForbiddenPermissions = map[string]forbiddenPermEntry{
	"implicit_enrollment":    {"IMPLICIT_ENROLLMENT_FORBIDDEN", "Passive collectors cannot perform implicit project or tenant enrollment"},
	"auto_enroll":            {"IMPLICIT_ENROLLMENT_FORBIDDEN", "Passive collectors cannot perform automatic workload enrollment"},
	"project_attach":         {"IMPLICIT_ENROLLMENT_FORBIDDEN", "Attaching to a compute project requires a separate opt-in workflow outside passive discovery"},
	"generic_remote_execution": {"REMOTE_EXECUTION_FORBIDDEN", "Generic remote execution is prohibited in passive collector plugins"},
	"remote_exec":            {"REMOTE_EXECUTION_FORBIDDEN", "Generic remote execution is prohibited in passive collector plugins"},
	"shell_exec":             {"REMOTE_EXECUTION_FORBIDDEN", "Arbitrary shell execution is prohibited in passive collector plugins"},
	"workload_start":         {"WORKLOAD_START_FORBIDDEN", "Starting compute workloads is prohibited in passive collector plugins"},
	"compute_start":          {"WORKLOAD_START_FORBIDDEN", "Starting compute workloads is prohibited in passive collector plugins"},
	"run_benchmarks":         {"WORKLOAD_START_FORBIDDEN", "Triggering new benchmarks is a policy-controlled write action, not passive discovery"},
	"task_schedule":          {"WORKLOAD_START_FORBIDDEN", "Scheduling compute tasks is prohibited in passive collector plugins"},
	"config_write":           {"CONFIG_MUTATION_FORBIDDEN", "Mutating local compute daemon configuration is prohibited in passive discovery"},
	"resource_ceiling_write": {"CONFIG_MUTATION_FORBIDDEN", "Changing compute resource ceilings is prohibited in passive discovery"},
	"daemon_control":         {"DAEMON_CONTROL_FORBIDDEN", "Controlling daemon lifecycle (pause/fold/finish/quit) is prohibited in passive discovery"},
	"catalog_direct_write":   {"COLLECTION_ISOLATION_FORBIDDEN", "Collectors cannot write directly to universal hardware_catalog or software_catalog schemas"},
}

// PassiveActionPermissions is the deny-by-default allowlist mapping passive actions to permissions.
var PassiveActionPermissions = map[string]string{
	"boinc.get_host_info":         "local_rpc_read",
	"boinc.get_cc_status":         "local_rpc_read",
	"boinc.get_state":             "local_rpc_read",
	"boinc.get_simple_gui_info":   "local_rpc_read",
	"boinc.get_project_status":    "local_rpc_read",
	"boinc.get_disk_usage":        "local_rpc_read",
	"fah.read_websocket_state":    "local_websocket_read",
	"osquery.run_allowlisted_query": "os_inventory_read",
	"fleet.read_enrolled_host":    "network_api_read",
	"local.read_config_readonly":  "local_file_read",
	"runtime.buffer_observation":  "telemetry_buffer_write",
}

// ForbiddenRuntimeActions permanently blocks mutating and workload-control operations.
var ForbiddenRuntimeActions = map[string]bool{
	"boinc.project_attach":  true,
	"boinc.run_benchmarks":  true,
	"boinc.set_run_mode":    true,
	"boinc.set_gpu_mode":    true,
	"boinc.quit":            true,
	"fah.cmd_state":         true,
	"fah.cmd_config":        true,
	"fah.cmd_link":          true,
	"fah.cmd_reset":         true,
	"fah.cmd_dump":          true,
	"runtime.exec_shell":    true,
	"runtime.implicit_enroll": true,
	"fold":                  true,
	"pause":                 true,
	"finish":                true,
	"run_benchmarks":        true,
	"project_attach":        true,
	"workload_started":      true,
	"workload_start":        true,
	"fah.fold":              true,
	"fah.pause":             true,
	"fah.finish":            true,
}

var loopbackHosts = map[string]bool{
	"127.0.0.1": true,
	"::1":       true,
	"localhost": true,
}

// GuardManifestPermissions rejects implicit enrollment, remote execution, workload starts, and unknown permissions.
func GuardManifestPermissions(m *PluginManifest) error {
	if m.ImplicitEnrollment {
		return newContractError(
			"IMPLICIT_ENROLLMENT_FORBIDDEN",
			"permissions.implicit_enrollment must be false for passive adapters",
			"permissions.implicit_enrollment",
		)
	}
	if m.RemoteExecution {
		return newContractError(
			"REMOTE_EXECUTION_FORBIDDEN",
			"permissions.remote_execution must be false for passive adapters",
			"permissions.remote_execution",
		)
	}
	if m.WorkloadStart {
		return newContractError(
			"WORKLOAD_START_FORBIDDEN",
			"permissions.workload_start must be false for passive adapters",
			"permissions.workload_start",
		)
	}
	for _, perm := range m.Permissions {
		if entry, forbidden := ForbiddenPermissions[perm]; forbidden {
			return newContractError(
				entry.Code,
				fmt.Sprintf("%s (requested: %q)", entry.Reason, perm),
				"permissions.allowed",
			)
		}
		if !AllowedPassivePermissions[perm] {
			return newContractError(
				"UNDECLARED_OR_UNKNOWN_PERMISSION",
				fmt.Sprintf("Permission %q is not in the passive runtime allowlist", perm),
				"permissions.allowed",
			)
		}
	}
	return nil
}

// GuardRuntimeAction enforces deny-by-default passive action authorization and blocks legacy FAH v7 port 36330.
func GuardRuntimeAction(m *PluginManifest, action string, endpoint string, port int, transportMode string) error {
	if m == nil {
		return newContractError("PLUGIN_NOT_LOADED", "manifest is required for action authorization", "manifest")
	}
	if strings.TrimSpace(action) == "" {
		return newContractError("UNLISTED_RUNTIME_ACTION", "action must be a non-empty string", "action")
	}

	if transportMode == "legacy_v7_tcp_36330" {
		return newContractError(
			"LEGACY_FAH_V7_PORT_FORBIDDEN",
			"legacy Folding@home v7 TCP port 36330 transport is unsupported and forbidden",
			"transport_mode",
		)
	}
	if port == FahLegacyV7Port {
		return newContractError(
			"LEGACY_FAH_V7_PORT_FORBIDDEN",
			"legacy Folding@home v7 TCP port 36330 is forbidden",
			"port",
		)
	}
	if strings.TrimSpace(endpoint) != "" {
		if err := validateActionEndpoint(m, endpoint); err != nil {
			return err
		}
	}

	if ForbiddenRuntimeActions[action] {
		return newContractError(
			"FORBIDDEN_RUNTIME_ACTION",
			fmt.Sprintf("Action %q is permanently blocked by the passive-only contract (ADR 0002)", action),
			"action",
		)
	}
	requiredPerm, ok := PassiveActionPermissions[action]
	if !ok {
		return newContractError(
			"UNLISTED_RUNTIME_ACTION",
			fmt.Sprintf("Action %q is not in the allowlisted passive action table (deny-by-default)", action),
			"action",
		)
	}
	for _, declared := range m.Permissions {
		if declared == requiredPerm {
			return nil
		}
	}
	return newContractError(
		"MISSING_DECLARED_PERMISSION",
		fmt.Sprintf("Plugin %q attempted %q without declaring %q", m.PluginID, action, requiredPerm),
		"permissions.allowed",
	)
}

func validateActionEndpoint(m *PluginManifest, endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		return newContractError("INVALID_ENDPOINT", fmt.Sprintf("invalid endpoint %q", endpoint), "endpoint")
	}
	if parsed.User != nil {
		return newContractError("INSECURE_CONFIGURATION", "embedded URL credentials are prohibited", "endpoint")
	}
	if portStr := parsed.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return newContractError("INVALID_ENDPOINT", fmt.Sprintf("invalid endpoint port %q", portStr), "endpoint")
		}
		if p == FahLegacyV7Port {
			return newContractError(
				"LEGACY_FAH_V7_PORT_FORBIDDEN",
				"legacy Folding@home v7 TCP port 36330 is forbidden",
				"endpoint",
			)
		}
	}
	host := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	if m.Isolation.NetworkEgress == "local_loopback_only" && !loopbackHosts[host] {
		return newContractError(
			"DESTINATION_NOT_ALLOWED",
			fmt.Sprintf("non-loopback host %q is forbidden under local_loopback_only", host),
			"endpoint",
		)
	}
	return nil
}

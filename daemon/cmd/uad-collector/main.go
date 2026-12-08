package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	stdruntime "runtime"
	"strconv"
	"strings"

	uadrt "github.com/Pick-Your-AI/universal-asset-discovery/daemon/internal/runtime"
)

const daemonVersion = "0.1.0-spike"

type decisionResponse struct {
	Decision string `json:"decision"`
	PluginID string `json:"plugin_id,omitempty"`
	Action   string `json:"action,omitempty"`
	Code     string `json:"code"`
	Reason   string `json:"reason"`
	Field    string `json:"field,omitempty"`
}

type validationResponse struct {
	Valid  bool   `json:"valid"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Field  string `json:"field,omitempty"`
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func contractErrFields(err error) (string, string, string) {
	if ce, ok := err.(*uadrt.ContractError); ok {
		return ce.Code, ce.Message, ce.Field
	}
	return "CONTRACT_ERROR", err.Error(), ""
}

func decodeObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func cmdValidateManifest(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector validate-manifest <json_path>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 2
	}
	manifest, err := uadrt.ValidateManifestBytes(raw)
	if err != nil {
		code, reason, field := contractErrFields(err)
		emitJSON(decisionResponse{
			Decision: "DENY",
			Code:     code,
			Reason:   reason,
			Field:    field,
		})
		return 1
	}
	emitJSON(decisionResponse{
		Decision: "ALLOW",
		PluginID: manifest.PluginID,
		Code:     "LOADED",
		Reason:   "Manifest passed schema, version, passive-permission, and isolation checks",
	})
	return 0
}

func cmdAuthorizeAction(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector authorize-action <json_path>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 2
	}
	obj, err := decodeObject(raw)
	if err != nil {
		emitJSON(decisionResponse{
			Decision: "DENY",
			Code:     "INVALID_REQUEST",
			Reason:   "authorize-action payload must be a JSON object",
		})
		return 1
	}

	action, _ := obj["action"].(string)
	endpoint, _ := obj["endpoint"].(string)
	transportMode, _ := obj["transport_mode"].(string)
	port := 0
	if pVal, hasPort := obj["port"]; hasPort && pVal != nil {
		num, ok := pVal.(json.Number)
		if !ok {
			emitJSON(decisionResponse{
				Decision: "DENY",
				Action:   action,
				Code:     "INVALID_PORT",
				Reason:   "port must be an integer",
				Field:    "port",
			})
			return 1
		}
		parsedPort, convErr := strconv.Atoi(num.String())
		if convErr != nil || parsedPort < 1 || parsedPort > 65535 {
			emitJSON(decisionResponse{
				Decision: "DENY",
				Action:   action,
				Code:     "INVALID_PORT",
				Reason:   "port must be in 1..65535",
				Field:    "port",
			})
			return 1
		}
		port = parsedPort
	}

	manifestRaw, ok := obj["manifest"].(map[string]any)
	if !ok {
		emitJSON(decisionResponse{
			Decision: "DENY",
			Action:   action,
			Code:     "INVALID_MANIFEST_ROOT",
			Reason:   "manifest object is required",
			Field:    "manifest",
		})
		return 1
	}
	manifest, err := uadrt.ValidateManifestMap(manifestRaw)
	if err != nil {
		code, reason, field := contractErrFields(err)
		emitJSON(decisionResponse{
			Decision: "DENY",
			Action:   action,
			Code:     code,
			Reason:   reason,
			Field:    field,
		})
		return 1
	}

	if err := uadrt.GuardRuntimeAction(manifest, action, endpoint, port, transportMode); err != nil {
		code, reason, field := contractErrFields(err)
		emitJSON(decisionResponse{
			Decision: "DENY",
			PluginID: manifest.PluginID,
			Action:   action,
			Code:     code,
			Reason:   reason,
			Field:    field,
		})
		return 1
	}

	emitJSON(decisionResponse{
		Decision: "ALLOW",
		PluginID: manifest.PluginID,
		Action:   action,
		Code:     "AUTHORIZED",
		Reason:   "Action is permitted under passive discovery contract",
	})
	return 0
}

func cmdValidateOutput(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector validate-output <json_path>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 2
	}
	if err := uadrt.ValidateOutputRequest(raw); err != nil {
		code, reason, field := contractErrFields(err)
		emitJSON(validationResponse{
			Valid:  false,
			Code:   code,
			Reason: reason,
			Field:  field,
		})
		return 1
	}
	emitJSON(validationResponse{
		Valid:  true,
		Code:   "OUTPUT_VALID",
		Reason: "Observation satisfies user_data boundary, compute_opt_in=false, and v1 envelope",
	})
	return 0
}

func cmdCheckBatch(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector check-batch <json_path>")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 2
	}
	res, err := uadrt.CheckBatchBytes(raw)
	emitJSON(res)
	if err != nil {
		return 1
	}
	return 0
}

func cmdBenchmark(args []string) int {
	fs := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	count := fs.Int("count", 500, "number of observations to normalize and validate")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := uadrt.RunValidationBenchmark(*count)
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchmark error: %v\n", err)
		return 1
	}
	emitJSON(res)
	if !res.WithinResourceBudget {
		return 1
	}
	return 0
}

func cmdVersion() int {
	emitJSON(map[string]any{
		"name":                "uad-collector",
		"version":             daemonVersion,
		"contract_version":    "1.0.0",
		"runtime_version":     uadrt.RuntimeVersionStr,
		"capability_boundary": "passive_discovery",
		"compute_opt_in":      false,
		"go_version":          stdruntime.Version(),
		"goos":                stdruntime.GOOS,
		"goarch":              stdruntime.GOARCH,
	})
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector <validate-manifest|authorize-action|validate-output|check-batch|benchmark|version> [args]")
		os.Exit(2)
	}
	subcmd := strings.TrimSpace(os.Args[1])
	rest := os.Args[2:]
	var code int
	switch subcmd {
	case "validate-manifest":
		code = cmdValidateManifest(rest)
	case "authorize-action":
		code = cmdAuthorizeAction(rest)
	case "validate-output":
		code = cmdValidateOutput(rest)
	case "check-batch":
		code = cmdCheckBatch(rest)
	case "benchmark":
		code = cmdBenchmark(rest)
	case "version":
		code = cmdVersion()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", subcmd)
		code = 2
	}
	os.Exit(code)
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	stdruntime "runtime"
	"strconv"
	"strings"
	"time"

	uadcollectors "github.com/Pick-Your-AI/universal-asset-discovery/daemon/internal/collectors"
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

func collectorErrFields(err error) (string, string, int) {
	if ce, ok := err.(*uadcollectors.CollectorError); ok {
		return ce.Code, ce.Reason, ce.StatusCode
	}
	if ce, ok := err.(*uadrt.ContractError); ok {
		return ce.Code, ce.Message, 0
	}
	return "COLLECTOR_ERROR", err.Error(), 0
}

func emitCollectorError(err error, extra map[string]any) int {
	code, reason, statusCode := collectorErrFields(err)
	payload := map[string]any{
		"status": "error",
		"code":   code,
		"reason": reason,
	}
	if statusCode > 0 {
		payload["http_status"] = statusCode
	}
	for k, v := range extra {
		payload[k] = v
	}
	emitJSON(payload)
	return 1
}

func cmdCollectBoinc(args []string) int {
	fs := flag.NewFlagSet("collect-boinc", flag.ContinueOnError)
	host := fs.String("host", uadcollectors.BoincDefaultHost, "BOINC loopback host")
	port := fs.Int("port", uadcollectors.BoincDefaultPort, "BOINC GUI RPC port")
	op := fs.String("op", "get_host_info", "allowlisted read-only BOINC RPC")
	password := fs.String("password", "", "optional BOINC GUI RPC password")
	timeout := fs.Duration("timeout", 5*time.Second, "RPC timeout")
	sourceID := fs.String("source-id", uadcollectors.DefaultSourceID, "source UUID")
	deviceID := fs.String("device-id", uadcollectors.DefaultDeviceID, "device UUID")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := uadcollectors.CheckBoincRPCPolicy(*op); err != nil {
		return emitCollectorError(err, map[string]any{"op": *op})
	}
	client, err := uadcollectors.NewBoincClient(uadcollectors.BoincConfig{
		Host:    *host,
		Port:    *port,
		Timeout: *timeout,
	})
	if err != nil {
		return emitCollectorError(err, map[string]any{"op": *op})
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if *password != "" {
		ok, authErr := client.Authorize(ctx, *password)
		if authErr != nil || !ok {
			if authErr == nil {
				authErr = fmt.Errorf("BOINC authorization rejected")
			}
			return emitCollectorError(authErr, map[string]any{"op": *op})
		}
	}

	reply, err := client.CallRPC(ctx, *op)
	if err != nil {
		return emitCollectorError(err, map[string]any{"op": *op})
	}
	obs, err := reply.CollectObservation(*sourceID, *deviceID)
	if err != nil {
		return emitCollectorError(err, map[string]any{"op": *op})
	}
	emitJSON(map[string]any{
		"status":      "ok",
		"op":          reply.Op,
		"fields":      reply.Fields,
		"observation": obs,
	})
	return 0
}

func cmdCollectFah(args []string) int {
	fs := flag.NewFlagSet("collect-fah", flag.ContinueOnError)
	endpoint := fs.String("endpoint", uadcollectors.FahDefaultEndpoint, "Folding@home Bastet ws:// endpoint")
	origin := fs.String("origin", "http://127.0.0.1", "HTTP Origin header")
	timeout := fs.Duration("timeout", 5*time.Second, "WebSocket timeout")
	sourceID := fs.String("source-id", uadcollectors.DefaultSourceID, "source UUID")
	deviceID := fs.String("device-id", uadcollectors.DefaultDeviceID, "device UUID")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	client, err := uadcollectors.NewFahClient(uadcollectors.FahConfig{
		Endpoint: *endpoint,
		Origin:   *origin,
		Timeout:  *timeout,
	})
	if err != nil {
		return emitCollectorError(err, map[string]any{"discovery_state": "unavailable"})
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	res, err := client.Observe(ctx)
	if err != nil {
		state := "unavailable"
		pings := 0
		if res != nil {
			state = res.DiscoveryState
			pings = res.PingsAnswered
		}
		return emitCollectorError(err, map[string]any{
			"discovery_state": state,
			"pings_answered":  pings,
		})
	}
	obs, err := res.CollectObservation(*sourceID, *deviceID)
	if err != nil {
		return emitCollectorError(err, map[string]any{"discovery_state": res.DiscoveryState})
	}
	emitJSON(map[string]any{
		"status":          "ok",
		"discovery_state": res.DiscoveryState,
		"pings_answered":  res.PingsAnswered,
		"closed_cleanly":  res.ClosedCleanly,
		"snapshot":        res.Snapshot,
		"observation":     obs,
	})
	return 0
}

func cmdCollectFleet(args []string) int {
	fs := flag.NewFlagSet("collect-fleet", flag.ContinueOnError)
	targetURL := fs.String("url", "", "Fleet HTTPS endpoint URL")
	method := fs.String("method", "GET", "HTTP method (strictly GET-only)")
	token := fs.String("token", "", "optional Bearer token (scrubbed from errors)")
	caFile := fs.String("ca-file", "", "optional CA PEM file")
	certPin := fs.String("cert-pin", "", "optional 64-hex SHA-256 leaf DER/SPKI pin")
	allowHosts := fs.String("allow-host", "", "comma-separated allowed URL hosts")
	loopbackOnly := fs.Bool("loopback-only", true, "restrict target host to loopback")
	timeout := fs.Duration("timeout", 5*time.Second, "HTTP timeout")
	sourceID := fs.String("source-id", uadcollectors.DefaultSourceID, "source UUID")
	deviceID := fs.String("device-id", uadcollectors.DefaultDeviceID, "device UUID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetURL) == "" {
		fmt.Fprintln(os.Stderr, "usage: uad-collector collect-fleet --url <https://...> [flags]")
		return 2
	}

	var allowed []string
	for _, h := range strings.Split(*allowHosts, ",") {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}

	client, err := uadcollectors.NewFleetClient(uadcollectors.FleetConfig{
		Timeout:          *timeout,
		LoopbackOnly:     *loopbackOnly,
		AllowedHosts:     allowed,
		CAFile:           *caFile,
		PinnedLeafSHA256: *certPin,
		BearerToken:      *token,
	})
	if err != nil {
		return emitCollectorError(err, nil)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	resp, err := client.Do(ctx, *method, *targetURL, nil)
	if err != nil {
		return emitCollectorError(err, nil)
	}
	obs, err := resp.CollectObservation(*sourceID, *deviceID)
	if err != nil {
		return emitCollectorError(err, nil)
	}
	emitJSON(map[string]any{
		"status":      "ok",
		"http_status": resp.StatusCode,
		"tls_version": resp.TLSVersion,
		"body":        resp.Body,
		"observation": obs,
	})
	return 0
}

func cmdCollectOsquery(args []string) int {
	fs := flag.NewFlagSet("collect-osquery", flag.ContinueOnError)
	query := fs.String("query", "", "allowlisted read-only SQL query")
	osqueryBin := fs.String("osquery-bin", "osqueryi", "path to osqueryi binary")
	recordedJSON := fs.String("recorded-json", "", "optional path to recorded osqueryi --json file")
	targetOS := fs.String("os", "", "optional target OS (linux|macos|windows)")
	timeout := fs.Duration("timeout", 15*time.Second, "execution timeout")
	sourceID := fs.String("source-id", uadcollectors.DefaultSourceID, "source UUID")
	deviceID := fs.String("device-id", uadcollectors.DefaultDeviceID, "device UUID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*query) == "" {
		fmt.Fprintln(os.Stderr, "usage: uad-collector collect-osquery --query <sql> [flags]")
		return 2
	}

	var customRunner uadcollectors.CommandRunner
	if strings.TrimSpace(*recordedJSON) != "" {
		recPath := *recordedJSON
		customRunner = func(ctx context.Context, binary string, runArgs ...string) ([]byte, error) {
			return os.ReadFile(recPath)
		}
	}

	runner := uadcollectors.NewOsqueryRunner(uadcollectors.OsqueryConfig{
		Binary:   *osqueryBin,
		TargetOS: *targetOS,
		Timeout:  *timeout,
		Runner:   customRunner,
	})

	res, err := runner.RunQuery(context.Background(), *query, *sourceID, *deviceID)
	if err != nil {
		return emitCollectorError(err, nil)
	}
	emitJSON(map[string]any{
		"status":          "ok",
		"table":           res.Table,
		"columns":         res.Columns,
		"rows":            res.Rows,
		"dropped_columns": res.DroppedColumns,
		"partial":         res.Partial,
		"observations":    res.Observations,
	})
	return 0
}

func cmdUploadBatch(args []string) int {
	fs := flag.NewFlagSet("upload-batch", flag.ContinueOnError)
	targetURL := fs.String("url", "", "ingest endpoint URL (/v1/observations:batch)")
	batchPath := fs.String("batch", "", "path to observation batch JSON file")
	idemKey := fs.String("idempotency-key", "", "optional Idempotency-Key header")
	token := fs.String("token", "", "optional Bearer token")
	caFile := fs.String("ca-file", "", "optional CA PEM file for https://")
	certPin := fs.String("cert-pin", "", "optional 64-hex SHA-256 leaf pin for https://")
	loopbackOnly := fs.Bool("loopback-only", true, "restrict uploader host to loopback")
	timeout := fs.Duration("timeout", 10*time.Second, "HTTP timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetURL) == "" || strings.TrimSpace(*batchPath) == "" {
		fmt.Fprintln(os.Stderr, "usage: uad-collector upload-batch --url <url> --batch <json_path> [flags]")
		return 2
	}

	rawBatch, err := os.ReadFile(*batchPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read error: %v\n", err)
		return 2
	}

	uploader, err := uadcollectors.NewBatchUploader(uadcollectors.UploaderConfig{
		EndpointURL:      *targetURL,
		Timeout:          *timeout,
		LoopbackOnly:     *loopbackOnly,
		BearerToken:      *token,
		CAFile:           *caFile,
		PinnedLeafSHA256: *certPin,
	})
	if err != nil {
		return emitCollectorError(err, nil)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	receipt, err := uploader.UploadRawBatch(ctx, rawBatch, *idemKey)
	if err != nil {
		// A 2xx response with rejected records or a bad receipt still
		// returns the receipt: show it with the error.
		return emitCollectorError(err, uploadReceiptFields(receipt))
	}
	out := uploadReceiptFields(receipt)
	out["status"] = "ok"
	emitJSON(out)
	return 0
}

func uploadReceiptFields(receipt *uadcollectors.UploadReceipt) map[string]any {
	if receipt == nil {
		return nil
	}
	out := map[string]any{
		"http_status":     receipt.StatusCode,
		"endpoint_url":    receipt.EndpointURL,
		"batch_id":        receipt.BatchID,
		"idempotency_key": receipt.IdempotencyKey,
		"record_count":    receipt.RecordCount,
		"byte_size":       receipt.ByteSize,
		"receipt":         receipt.ResponseBody,
	}
	if receipt.Counts != nil {
		out["counts"] = receipt.Counts
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: uad-collector <validate-manifest|authorize-action|validate-output|check-batch|benchmark|version|collect-boinc|collect-fah|collect-fleet|collect-osquery|upload-batch> [args]")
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
	case "collect-boinc":
		code = cmdCollectBoinc(rest)
	case "collect-fah":
		code = cmdCollectFah(rest)
	case "collect-fleet":
		code = cmdCollectFleet(rest)
	case "collect-osquery":
		code = cmdCollectOsquery(rest)
	case "upload-batch":
		code = cmdUploadBatch(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", subcmd)
		code = 2
	}
	os.Exit(code)
}

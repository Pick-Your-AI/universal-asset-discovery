package collectors

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	uadrt "github.com/Pick-Your-AI/universal-asset-discovery/daemon/internal/runtime"
)

const (
	// FahDefaultEndpoint is the default local Bastet v8.5 WebSocket endpoint.
	FahDefaultEndpoint = "ws://127.0.0.1:7396/api/websocket"
	// FahBastetPath is the sole permitted WebSocket path.
	FahBastetPath = "/api/websocket"
	// FahMaxPayloadBytes caps WebSocket message assembly at 2 MiB.
	FahMaxPayloadBytes = 2 * 1024 * 1024

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	wsOpcodeContinuation byte = 0x0
	wsOpcodeText         byte = 0x1
	wsOpcodeBinary       byte = 0x2
	wsOpcodeClose        byte = 0x8
	wsOpcodePing         byte = 0x9
	wsOpcodePong         byte = 0xA
)

// FahSnapshot holds the decoded initial Bastet v8.5 state snapshot branches.
type FahSnapshot struct {
	Info   map[string]any `json:"info"`
	GPUs   any            `json:"gpus,omitempty"`
	Groups any            `json:"groups,omitempty"`
	Config map[string]any `json:"config,omitempty"`
	Units  any            `json:"units,omitempty"`
	Raw    map[string]any `json:"-"`
}

// FahConfig configures the receive-only Folding@home Bastet WebSocket client.
type FahConfig struct {
	Endpoint        string
	Origin          string
	Timeout         time.Duration
	MaxPayloadBytes int
}

// FahResult summarizes a passive Folding@home WebSocket observation.
type FahResult struct {
	DiscoveryState string       `json:"discovery_state"`
	Reason         string       `json:"reason"`
	HTTPStatus     int          `json:"http_status,omitempty"`
	PingsAnswered  int          `json:"pings_answered"`
	ClosedCleanly  bool         `json:"closed_cleanly"`
	Snapshot       *FahSnapshot `json:"snapshot,omitempty"`
}

// FahClient is a pure stdlib RFC 6455 receive-only WebSocket client for Bastet v8.5.
type FahClient struct {
	host            string
	port            int
	path            string
	origin          string
	timeout         time.Duration
	maxPayloadBytes int
}

// ValidateFahEndpoint verifies ws:// scheme, loopback host, non-36330 port, and /api/websocket path pre-dial.
func ValidateFahEndpoint(rawEndpoint string) (string, int, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawEndpoint))
	if err != nil || parsed.Host == "" {
		return "", 0, "", newCollectorError("INVALID_ENDPOINT", fmt.Sprintf("invalid FAH endpoint %q", rawEndpoint))
	}
	if strings.ToLower(parsed.Scheme) != "ws" {
		return "", 0, "", newCollectorError(
			"INSECURE_CONFIGURATION",
			fmt.Sprintf("Bastet loopback WebSocket requires ws:// scheme, got %q", parsed.Scheme),
		)
	}
	if parsed.User != nil {
		return "", 0, "", newCollectorError("INSECURE_CONFIGURATION", "embedded URL credentials are prohibited")
	}

	host, err := ValidateLoopbackHost(parsed.Hostname())
	if err != nil {
		return "", 0, "", err
	}

	port := 7396
	if portStr := parsed.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, "", newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("invalid port %q", portStr))
		}
		port = p
	}
	if _, err := ValidatePort(port); err != nil {
		return "", 0, "", err
	}
	if parsed.Path != FahBastetPath || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", 0, "", newCollectorError(
			"DESTINATION_NOT_ALLOWED",
			fmt.Sprintf("Bastet WebSocket path must be %q, got %q", FahBastetPath, parsed.Path),
		)
	}
	return host, port, parsed.Path, nil
}

// NewFahClient validates endpoint parameters pre-dial and creates a receive-only FahClient.
func NewFahClient(cfg FahConfig) (*FahClient, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = FahDefaultEndpoint
	}
	host, port, path, err := ValidateFahEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	origin := strings.TrimSpace(cfg.Origin)
	if origin == "" {
		origin = "http://127.0.0.1"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	maxPayload := cfg.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = FahMaxPayloadBytes
	}
	if maxPayload > FahMaxPayloadBytes {
		return nil, newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("maxPayloadBytes %d exceeds 2 MiB", maxPayload))
	}
	return &FahClient{
		host:            host,
		port:            port,
		path:            path,
		origin:          origin,
		timeout:         timeout,
		maxPayloadBytes: maxPayload,
	}, nil
}

// SendCommand always refuses client->backend command frames in passive discovery mode.
func (c *FahClient) SendCommand(_ any) error {
	return newCollectorError(
		"FORBIDDEN_RUNTIME_ACTION",
		"client->backend WebSocket command frames are forbidden in passive discovery",
	)
}

// SendText always refuses outbound text frames in passive discovery mode.
func (c *FahClient) SendText(_ string) error {
	return newCollectorError(
		"FORBIDDEN_RUNTIME_ACTION",
		"outbound WebSocket text frames are forbidden in passive discovery",
	)
}

func sendMaskedControlFrame(conn net.Conn, opcode byte, payload []byte) error {
	if opcode != wsOpcodeClose && opcode != wsOpcodePong {
		return newCollectorError(
			"FORBIDDEN_RUNTIME_ACTION",
			fmt.Sprintf("client WebSocket opcode 0x%x is forbidden in passive mode", opcode),
		)
	}
	if len(payload) > 125 {
		payload = payload[:125]
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	frame := make([]byte, 2+4+len(payload))
	frame[0] = 0x80 | opcode
	frame[1] = 0x80 | byte(len(payload))
	copy(frame[2:6], mask[:])
	for i, b := range payload {
		frame[6+i] = b ^ mask[i%4]
	}
	for written := 0; written < len(frame); {
		n, err := conn.Write(frame[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func readWSHandshake(r *bufio.Reader) (int, map[string]string, error) {
	var total int
	var lines []string
	for {
		line, err := r.ReadString('\n')
		total += len(line)
		if total > 16384 {
			return 0, nil, newCollectorError("PAYLOAD_TOO_LARGE", "HTTP upgrade response headers exceeded 16 KiB")
		}
		if err != nil {
			return 0, nil, newCollectorError("CONNECTION_FAILED", fmt.Sprintf("WebSocket upgrade read failed: %v", err))
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		lines = append(lines, trimmed)
	}
	if len(lines) == 0 {
		return 0, nil, newCollectorError("CONNECTION_FAILED", "empty HTTP upgrade response")
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 2 {
		return 0, nil, newCollectorError("CONNECTION_FAILED", fmt.Sprintf("malformed HTTP status line %q", lines[0]))
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, newCollectorError("CONNECTION_FAILED", fmt.Sprintf("invalid HTTP status %q", parts[1]))
	}
	headers := make(map[string]string, len(lines)-1)
	for _, h := range lines[1:] {
		if idx := strings.IndexByte(h, ':'); idx != -1 {
			k := strings.ToLower(strings.TrimSpace(h[:idx]))
			v := strings.TrimSpace(h[idx+1:])
			headers[k] = v
		}
	}
	return status, headers, nil
}

func readWSFrame(r *bufio.Reader, maxPayload int) (bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin := (hdr[0] & 0x80) != 0
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > uint64(maxPayload) {
		return false, 0, nil, newCollectorError(
			"PAYLOAD_TOO_LARGE",
			fmt.Sprintf("WebSocket frame length %d exceeds max %d", length, maxPayload),
		)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

func decodeFahSnapshot(rawJSON []byte) (*FahSnapshot, error) {
	dec := json.NewDecoder(strings.NewReader(string(rawJSON)))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, newCollectorError("MALFORMED_SNAPSHOT", fmt.Sprintf("invalid FAH snapshot JSON: %v", err))
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		return nil, newCollectorError("MALFORMED_SNAPSHOT", "FAH snapshot must be a JSON object")
	}
	if _, hasCmd := root["cmd"]; hasCmd {
		return nil, newCollectorError("FORBIDDEN_RUNTIME_ACTION", "command frame forbidden in passive discovery")
	}
	infoObj, ok := root["info"].(map[string]any)
	if !ok {
		return nil, newCollectorError("MALFORMED_SNAPSHOT", "FAH snapshot missing required 'info' object")
	}
	ver, ok := infoObj["version"].(string)
	if !ok || strings.TrimSpace(ver) == "" {
		return nil, newCollectorError("MALFORMED_SNAPSHOT", "FAH snapshot 'info.version' must be a non-empty string")
	}

	snap := &FahSnapshot{
		Info:   infoObj,
		GPUs:   root["gpus"],
		Groups: root["groups"],
		Units:  root["units"],
		Raw:    root,
	}
	if cfgMap, ok := root["config"].(map[string]any); ok {
		snap.Config = cfgMap
	}
	return snap, nil
}

// Observe performs the RFC 6455 handshake, answers PINGs with PONGs, reads the initial state snapshot, and closes cleanly.
func (c *FahClient) Observe(ctx context.Context) (*FahResult, error) {
	addr := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res := &FahResult{
			DiscoveryState: "unavailable",
			Reason:         fmt.Sprintf("connect failed: %v", err),
		}
		return res, newCollectorError("UNAVAILABLE", res.Reason)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.timeout))

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	acceptHash := sha1.Sum([]byte(wsKey + wsGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(acceptHash[:])

	hostHeader := c.host
	if strings.Contains(hostHeader, ":") {
		hostHeader = "[" + hostHeader + "]"
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: %s\r\n\r\n",
		c.path, hostHeader, c.port, wsKey, c.origin,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		res := &FahResult{DiscoveryState: "unavailable", Reason: fmt.Sprintf("handshake write failed: %v", err)}
		return res, newCollectorError("UNAVAILABLE", res.Reason)
	}

	reader := bufio.NewReaderSize(conn, 16384)
	status, headers, err := readWSHandshake(reader)
	if err != nil {
		return &FahResult{DiscoveryState: "unavailable", Reason: err.Error()}, err
	}
	if status == 403 {
		res := &FahResult{
			DiscoveryState: "permission_denied",
			HTTPStatus:     403,
			Reason:         "HTTP 403 Origin rejected",
		}
		return res, newCollectorStatusError("PERMISSION_DENIED", res.Reason, 403)
	}
	if status != 101 {
		reason := fmt.Sprintf("expected HTTP 101 Switching Protocols, got %d", status)
		return &FahResult{DiscoveryState: "unavailable", HTTPStatus: status, Reason: reason},
			newCollectorStatusError("CONNECTION_FAILED", reason, status)
	}
	if strings.ToLower(headers["upgrade"]) != "websocket" {
		return &FahResult{DiscoveryState: "unavailable", Reason: "missing Upgrade: websocket header"},
			newCollectorError("CONNECTION_FAILED", "missing Upgrade: websocket header")
	}
	if !strings.Contains(strings.ToLower(headers["connection"]), "upgrade") {
		return &FahResult{DiscoveryState: "unavailable", Reason: "missing Connection: Upgrade header"},
			newCollectorError("CONNECTION_FAILED", "missing Connection: Upgrade header")
	}
	if headers["sec-websocket-accept"] != expectedAccept {
		return &FahResult{DiscoveryState: "unavailable", Reason: "Sec-WebSocket-Accept mismatch"},
			newCollectorError("CONNECTION_FAILED", "Sec-WebSocket-Accept mismatch")
	}

	var pingsAnswered int
	var assembled []byte

	for {
		fin, opcode, payload, err := readWSFrame(reader, c.maxPayloadBytes)
		if err != nil {
			if ce, ok := err.(*CollectorError); ok {
				return &FahResult{DiscoveryState: "unavailable", Reason: ce.Reason, PingsAnswered: pingsAnswered}, ce
			}
			return &FahResult{DiscoveryState: "unavailable", Reason: err.Error(), PingsAnswered: pingsAnswered},
				newCollectorError("CONNECTION_FAILED", err.Error())
		}

		switch opcode {
		case wsOpcodePing:
			if err := sendMaskedControlFrame(conn, wsOpcodePong, payload); err != nil {
				return &FahResult{DiscoveryState: "unavailable", Reason: err.Error(), PingsAnswered: pingsAnswered},
					newCollectorError("CONNECTION_FAILED", err.Error())
			}
			pingsAnswered++
		case wsOpcodePong:
			continue
		case wsOpcodeClose:
			closedCleanly := sendMaskedControlFrame(conn, wsOpcodeClose, nil) == nil
			res := &FahResult{
				DiscoveryState: "unavailable",
				Reason:         "server closed WebSocket before sending state snapshot",
				PingsAnswered:  pingsAnswered,
				ClosedCleanly:  closedCleanly,
			}
			return res, newCollectorError("UNAVAILABLE", res.Reason)
		case wsOpcodeText, wsOpcodeBinary, wsOpcodeContinuation:
			if len(assembled)+len(payload) > c.maxPayloadBytes {
				return &FahResult{DiscoveryState: "unavailable", Reason: "fragmented message exceeded max_payload_bytes", PingsAnswered: pingsAnswered},
					newCollectorError("PAYLOAD_TOO_LARGE", "fragmented WebSocket message exceeded max_payload_bytes")
			}
			assembled = append(assembled, payload...)
			if !fin {
				continue
			}
			snap, err := decodeFahSnapshot(assembled)
			if err != nil {
				return &FahResult{DiscoveryState: "unavailable", Reason: err.Error(), PingsAnswered: pingsAnswered}, err
			}
			closedCleanly := sendMaskedControlFrame(conn, wsOpcodeClose, nil) == nil
			return &FahResult{
				DiscoveryState: "ready",
				HTTPStatus:     101,
				Reason:         "ok",
				PingsAnswered:  pingsAnswered,
				ClosedCleanly:  closedCleanly,
				Snapshot:       snap,
			}, nil
		default:
			return &FahResult{DiscoveryState: "unavailable", Reason: fmt.Sprintf("unsupported WS opcode 0x%x", opcode), PingsAnswered: pingsAnswered},
				newCollectorError("PROTOCOL_ERROR", fmt.Sprintf("unsupported WebSocket opcode 0x%x", opcode))
		}
	}
}

// CollectObservation converts a FahResult snapshot into a validated, sanitized user_data v1 observation.
func (r *FahResult) CollectObservation(sourceID, deviceID string) (map[string]any, error) {
	if r == nil || r.Snapshot == nil {
		return nil, newCollectorError("UNAVAILABLE", "no FAH snapshot available for observation")
	}
	sanitizedInfo := make(map[string]any)
	for _, k := range []string{"version", "os", "cpu", "cpus", "mode"} {
		if v, exists := r.Snapshot.Info[k]; exists {
			sanitizedInfo[k] = v
		}
	}
	if _, hasVer := sanitizedInfo["version"]; !hasVer {
		sanitizedInfo["version"] = r.Snapshot.Info["version"]
	}

	rawVal := map[string]any{
		"source_family": "foldingathome",
		"info":          sanitizedInfo,
		"has_gpus":      r.Snapshot.GPUs != nil,
		"has_groups":    r.Snapshot.Groups != nil,
		"has_config":    r.Snapshot.Config != nil,
		"has_units":     r.Snapshot.Units != nil,
	}
	if hitKey, hitPath := uadrt.FindForbiddenControlKey(r.Snapshot.Raw, "snapshot"); hitKey != "" {
		return nil, newCollectorError("FORBIDDEN_CONTROL_KEY", fmt.Sprintf("forbidden control key %q at %s", hitKey, hitPath))
	}
	normVal := map[string]any{
		"source_family":  "foldingathome",
		"client_version": sanitizedInfo["version"],
		"disposition":    "healthy",
		"pings_answered": r.PingsAnswered,
	}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	return BuildObservationEnvelope(
		sourceID,
		deviceID,
		"fah:bastet-snapshot",
		"",
		nowTS,
		rawVal,
		normVal,
		"observed",
		[]string{"fah_bastet_websocket"},
	)
}

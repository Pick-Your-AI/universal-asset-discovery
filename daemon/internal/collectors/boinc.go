package collectors

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// BoincDefaultHost is the default local BOINC GUI RPC address.
	BoincDefaultHost = "127.0.0.1"
	// BoincDefaultPort is the standard BOINC GUI RPC TCP port.
	BoincDefaultPort = 31416
	// BoincFrameDelimiter is the 0x03 ETX delimiter used by BOINC GUI RPC.
	BoincFrameDelimiter byte = 0x03
	// BoincMaxRequestBytes caps outbound GUI RPC request frames.
	BoincMaxRequestBytes = 4096
	// BoincMaxReplyBytes caps inbound GUI RPC replies at 2 MiB.
	BoincMaxReplyBytes = 2 * 1024 * 1024
)

// BoincAllowedRPCs lists the read-only passive BOINC GUI RPC operations.
var BoincAllowedRPCs = map[string]bool{
	"get_host_info":  true,
	"get_state":      true,
	"get_cc_status":  true,
	"get_disk_usage": true,
}

// BoincMutatingRPCs lists state-mutating or compute-control RPCs refused pre-wire.
var BoincMutatingRPCs = map[string]bool{
	"project_attach":            true,
	"project_attach_poll":       true,
	"project_op":                true,
	"run_benchmarks":            true,
	"set_run_mode":              true,
	"set_gpu_mode":              true,
	"set_network_mode":          true,
	"set_host_info":             true,
	"set_global_prefs_override": true,
	"read_cc_config":            true,
	"result_op":                 true,
	"file_transfer_op":          true,
	"acct_mgr_rpc":              true,
	"quit":                      true,
	"get_messages":              true,
}

// BoincReply holds a parsed, bounded BOINC GUI RPC XML reply.
type BoincReply struct {
	Op      string            `json:"op"`
	RootTag string            `json:"root_tag"`
	Fields  map[string]string `json:"fields"`
	Raw     string            `json:"-"`
}

// BoincConfig configures a loopback-only passive BOINC GUI RPC client.
type BoincConfig struct {
	Host          string
	Port          int
	Timeout       time.Duration
	MaxReplyBytes int
}

// BoincClient is a bounded, loopback-only passive BOINC GUI RPC client.
type BoincClient struct {
	host          string
	port          int
	timeout       time.Duration
	maxReplyBytes int
	conn          net.Conn
	rxBuf         []byte
}

// NewBoincClient validates loopback host & port bounds pre-dial and creates a BoincClient.
func NewBoincClient(cfg BoincConfig) (*BoincClient, error) {
	hostInput := cfg.Host
	if strings.TrimSpace(hostInput) == "" {
		hostInput = BoincDefaultHost
	}
	host, err := ValidateLoopbackHost(hostInput)
	if err != nil {
		return nil, err
	}
	port := cfg.Port
	if port == 0 {
		port = BoincDefaultPort
	}
	if _, err := ValidatePort(port); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	maxReply := cfg.MaxReplyBytes
	if maxReply <= 0 {
		maxReply = BoincMaxReplyBytes
	}
	if maxReply > BoincMaxReplyBytes {
		return nil, newCollectorError("INSECURE_CONFIGURATION", fmt.Sprintf("maxReplyBytes %d exceeds 2 MiB ceiling", maxReply))
	}
	return &BoincClient{
		host:          host,
		port:          port,
		timeout:       timeout,
		maxReplyBytes: maxReply,
	}, nil
}

// CheckBoincRPCPolicy enforces the read-only BOINC RPC allowlist pre-wire.
func CheckBoincRPCPolicy(op string) error {
	name := strings.TrimSpace(op)
	if name == "" {
		return newCollectorError("FORBIDDEN_RUNTIME_ACTION", "BOINC RPC name must be non-empty")
	}
	if BoincMutatingRPCs[name] {
		return newCollectorError(
			"FORBIDDEN_RUNTIME_ACTION",
			fmt.Sprintf("mutating BOINC RPC %q is permanently blocked pre-wire", name),
		)
	}
	if !BoincAllowedRPCs[name] {
		return newCollectorError(
			"FORBIDDEN_RUNTIME_ACTION",
			fmt.Sprintf("BOINC RPC %q is not in passive allowlist", name),
		)
	}
	return nil
}

func (c *BoincClient) connectOnce(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	dialer := &net.Dialer{Timeout: c.timeout}
	addr := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return newCollectorError("DAEMON_OFFLINE", fmt.Sprintf("failed to dial BOINC loopback %s: %v", addr, err))
	}
	c.conn = conn
	c.rxBuf = c.rxBuf[:0]
	return nil
}

// Close closes any underlying TCP connection.
func (c *BoincClient) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	c.rxBuf = nil
	return err
}

func (c *BoincClient) sendFrame(frame []byte) error {
	if len(frame) > BoincMaxRequestBytes {
		return newCollectorError(
			"PAYLOAD_TOO_LARGE",
			fmt.Sprintf("BOINC request frame %d bytes exceeds %d", len(frame), BoincMaxRequestBytes),
		)
	}
	if c.conn == nil {
		return newCollectorError("DAEMON_OFFLINE", "BOINC transport is not connected")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	for written := 0; written < len(frame); {
		n, err := c.conn.Write(frame[written:])
		if err != nil {
			return newCollectorError("DAEMON_OFFLINE", fmt.Sprintf("BOINC write failed: %v", err))
		}
		written += n
	}
	return nil
}

func (c *BoincClient) recvFrame() ([]byte, error) {
	if c.conn == nil {
		return nil, newCollectorError("DAEMON_OFFLINE", "BOINC transport is not connected")
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(c.timeout))
	tmp := make([]byte, 4096)
	for {
		if idx := bytes.IndexByte(c.rxBuf, BoincFrameDelimiter); idx != -1 {
			end := idx + 1
			if end > c.maxReplyBytes {
				return nil, newCollectorError(
					"PAYLOAD_TOO_LARGE",
					fmt.Sprintf("BOINC reply frame %d bytes exceeds limit %d", end, c.maxReplyBytes),
				)
			}
			frame := append([]byte(nil), c.rxBuf[:end]...)
			remaining := len(c.rxBuf) - end
			copy(c.rxBuf[:remaining], c.rxBuf[end:])
			c.rxBuf = c.rxBuf[:remaining]
			return frame, nil
		}
		if len(c.rxBuf) >= c.maxReplyBytes {
			return nil, newCollectorError(
				"PAYLOAD_TOO_LARGE",
				fmt.Sprintf("BOINC reply exceeded limit %d bytes before 0x03 delimiter", c.maxReplyBytes),
			)
		}
		toRead := c.maxReplyBytes - len(c.rxBuf) + 1
		if toRead > len(tmp) {
			toRead = len(tmp)
		}
		n, err := c.conn.Read(tmp[:toRead])
		if n > 0 {
			c.rxBuf = append(c.rxBuf, tmp[:n]...)
			if len(c.rxBuf) > c.maxReplyBytes && bytes.IndexByte(c.rxBuf, BoincFrameDelimiter) == -1 {
				return nil, newCollectorError(
					"PAYLOAD_TOO_LARGE",
					fmt.Sprintf("BOINC reply exceeded limit %d bytes before 0x03 delimiter", c.maxReplyBytes),
				)
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil, newCollectorError("TIMEOUT", "BOINC RPC read timed out")
			}
			if err == io.EOF {
				if idx := bytes.IndexByte(c.rxBuf, BoincFrameDelimiter); idx != -1 {
					continue
				}
				return nil, newCollectorError("MALFORMED_FRAME", "BOINC connection closed before 0x03 delimiter")
			}
			return nil, newCollectorError("DAEMON_OFFLINE", fmt.Sprintf("BOINC read failed: %v", err))
		}
	}
}

func parseBoincReply(op string, rawFrame []byte) (*BoincReply, error) {
	if bytes.Count(rawFrame, []byte{BoincFrameDelimiter}) > 1 {
		return nil, newCollectorError("MALFORMED_FRAME", "multiple 0x03 frame delimiters in BOINC reply")
	}
	trimmed := bytes.TrimSuffix(rawFrame, []byte{BoincFrameDelimiter})
	upper := bytes.ToUpper(trimmed)
	if bytes.Contains(upper, []byte("<!DOCTYPE")) || bytes.Contains(upper, []byte("<!ENTITY")) {
		return nil, newCollectorError("MALFORMED_FRAME", "DTD and XML entities are rejected in BOINC replies")
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true

	type xmlFrame struct {
		tag      string
		hasChild bool
		text     strings.Builder
	}
	var stack []*xmlFrame
	var rootTag string
	fields := make(map[string]string)

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, newCollectorError("MALFORMED_FRAME", fmt.Sprintf("invalid BOINC XML: %v", err))
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if rootTag == "" {
				rootTag = t.Name.Local
				if rootTag != "boinc_gui_rpc_reply" {
					return nil, newCollectorError("MALFORMED_FRAME", fmt.Sprintf("unexpected BOINC root tag %q", rootTag))
				}
			}
			if len(stack) > 0 {
				stack[len(stack)-1].hasChild = true
			}
			stack = append(stack, &xmlFrame{tag: t.Name.Local})
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, newCollectorError("MALFORMED_FRAME", "unbalanced BOINC XML")
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !top.hasChild && top.tag != "boinc_gui_rpc_reply" {
				fields[top.tag] = strings.TrimSpace(top.text.String())
			}
		}
	}

	if rootTag != "boinc_gui_rpc_reply" {
		return nil, newCollectorError("MALFORMED_FRAME", "missing boinc_gui_rpc_reply wrapper")
	}
	if _, unauth := fields["unauthorized"]; unauth {
		return nil, newCollectorError("PERMISSION_DENIED", "BOINC daemon rejected authorization")
	}

	return &BoincReply{
		Op:      op,
		RootTag: rootTag,
		Fields:  fields,
		Raw:     string(rawFrame),
	}, nil
}

// Authorize performs the BOINC auth1 / auth2 nonce handshake without leaking the password.
func (c *BoincClient) Authorize(ctx context.Context, password string) (bool, error) {
	if err := c.connectOnce(ctx); err != nil {
		return false, err
	}
	auth1Req := []byte("<boinc_gui_rpc_request><auth1/></boinc_gui_rpc_request>\x03")
	if err := c.sendFrame(auth1Req); err != nil {
		return false, err
	}
	nonceBytes, err := c.recvFrame()
	if err != nil {
		return false, err
	}
	nonceReply, err := parseBoincReply("auth1", nonceBytes)
	if err != nil {
		return false, err
	}
	nonce := nonceReply.Fields["nonce"]
	if nonce == "" {
		return false, newCollectorError("PERMISSION_DENIED", "missing BOINC auth1 nonce")
	}

	sum := md5.Sum([]byte(nonce + password))
	nonceHash := hex.EncodeToString(sum[:])

	auth2Req := []byte(fmt.Sprintf(
		"<boinc_gui_rpc_request><auth2><nonce_hash>%s</nonce_hash></auth2></boinc_gui_rpc_request>\x03",
		nonceHash,
	))
	if err := c.sendFrame(auth2Req); err != nil {
		return false, err
	}
	authBytes, err := c.recvFrame()
	if err != nil {
		return false, err
	}
	authReply, err := parseBoincReply("auth2", authBytes)
	if err != nil {
		return false, err
	}
	_, authorized := authReply.Fields["authorized"]
	if !authorized {
		return false, newCollectorError("PERMISSION_DENIED", "BOINC auth2 failed")
	}
	return true, nil
}

// CallRPC executes an allowlisted passive BOINC GUI RPC and returns the parsed reply.
func (c *BoincClient) CallRPC(ctx context.Context, op string) (*BoincReply, error) {
	if err := CheckBoincRPCPolicy(op); err != nil {
		return nil, err
	}
	if err := c.connectOnce(ctx); err != nil {
		return nil, err
	}
	req := []byte(fmt.Sprintf("<boinc_gui_rpc_request><%s/></boinc_gui_rpc_request>\x03", op))
	if err := c.sendFrame(req); err != nil {
		return nil, err
	}
	rawFrame, err := c.recvFrame()
	if err != nil {
		return nil, err
	}
	return parseBoincReply(op, rawFrame)
}

// CollectObservation converts a parsed BOINC reply into a validated user_data v1 observation.
func (r *BoincReply) CollectObservation(sourceID, deviceID string) (map[string]any, error) {
	rawCopy := make(map[string]any, len(r.Fields)+1)
	rawCopy["rpc_op"] = r.Op
	for k, v := range r.Fields {
		rawCopy[k] = v
	}
	norm := map[string]any{
		"source_family": "boinc",
		"rpc_op":        r.Op,
		"field_count":   len(r.Fields),
	}
	if v, ok := r.Fields["p_ncpus"]; ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			norm["cpu_count"] = n
		}
	}
	if v, ok := r.Fields["os_name"]; ok && v != "" {
		norm["os_name"] = v
	}
	if v, ok := r.Fields["client_version"]; ok && v != "" {
		norm["client_version"] = v
	}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	return BuildObservationEnvelope(
		sourceID,
		deviceID,
		"boinc:"+r.Op,
		"",
		nowTS,
		rawCopy,
		norm,
		"observed",
		[]string{"boinc_loopback_rpc"},
	)
}

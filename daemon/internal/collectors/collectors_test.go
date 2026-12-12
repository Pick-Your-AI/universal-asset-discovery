package collectors

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	uadrt "github.com/Pick-Your-AI/universal-asset-discovery/daemon/internal/runtime"
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_OSQUERY_HELPER") == "1" {
		// Cross-platform synthetic osqueryi --json stub helper for subprocess tests.
		for _, arg := range os.Args[1:] {
			if strings.Contains(strings.ToLower(arg), "from cpu_info") {
				fmt.Print(`[{"model":"Synthetic Core v1","number_of_cores":"8","logical_processors":"16"}]`)
				os.Exit(0)
			}
		}
		fmt.Print(`[{"hostname":"synthetic-node-01","cpu_brand":"Synthetic CPU","hardware_model":"Workstation-X","hardware_serial":"SHOULD_BE_DROPPED"}]`)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testObservation(idx int) map[string]any {
	return map[string]any{
		"source_id":         DefaultSourceID,
		"source_record_id":  fmt.Sprintf("test-rec-%04d", idx),
		"device_id":         DefaultDeviceID,
		"observation_id":    fmt.Sprintf("00000000-0000-4000-8000-%012x", idx+1),
		"observed_at":       "2026-12-08T00:00:00Z",
		"ingested_at":       "2026-12-08T00:00:01Z",
		"collector_version": CollectorVersion,
		"schema_version":    "1.0.0",
		"raw_value": map[string]any{
			"p_ncpus": 8,
			"os_name": "Linux",
		},
		"normalized_value": map[string]any{
			"field_name":       "cpu_count",
			"value":            8,
			"value_state":      "observed",
			"permission_state": "granted",
			"passive_only":     true,
			"compute_opt_in":   false,
		},
		"catalog_id":       nil,
		"match_confidence": nil,
		"quality": map[string]any{
			"state":   "observed",
			"reasons": []any{"synthetic_unit_test"},
		},
	}
}

func readWSClientRequest(r *bufio.Reader) (string, map[string]string, error) {
	reqLine, err := r.ReadString('\n')
	if err != nil {
		return "", nil, err
	}
	reqLine = strings.TrimRight(reqLine, "\r\n")
	headers := make(map[string]string)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if idx := strings.IndexByte(trimmed, ':'); idx != -1 {
			k := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
			v := strings.TrimSpace(trimmed[idx+1:])
			headers[k] = v
		}
	}
	return reqLine, headers, nil
}

func readUntilDelimiter(conn net.Conn, delim byte) ([]byte, error) {
	var buf []byte
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if idx := strings.IndexByte(string(buf), delim); idx != -1 {
				return buf[:idx+1], nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func TestBoincLoopbackAndNegativeControls(t *testing.T) {
	// Negative controls before any dial.
	if _, err := NewBoincClient(BoincConfig{Host: "192.0.2.10", Port: 31416}); err == nil {
		t.Fatal("expected non-loopback host to be rejected")
	}
	if _, err := NewBoincClient(BoincConfig{Host: "127.0.0.1", Port: 36330}); err == nil {
		t.Fatal("expected port 36330 to be rejected")
	}
	if _, err := NewBoincClient(BoincConfig{Host: "::1", Port: 31416}); err != nil {
		t.Fatalf("expected ::1 loopback to be allowed, got %v", err)
	}
	if _, err := NewBoincClient(BoincConfig{Host: "localhost", Port: 31416}); err != nil {
		t.Fatalf("expected localhost loopback to be allowed, got %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	const password = "test-boinc-rpc-secret"
	const nonce = "nonce-42"

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		for {
			frame, readErr := readUntilDelimiter(conn, BoincFrameDelimiter)
			if readErr != nil {
				return
			}
			req := string(frame)
			switch {
			case strings.Contains(req, "<auth1/>"):
				_, _ = io.WriteString(conn, fmt.Sprintf("<boinc_gui_rpc_reply><nonce>%s</nonce></boinc_gui_rpc_reply>\x03", nonce))
			case strings.Contains(req, "<auth2>"):
				sum := md5.Sum([]byte(nonce + password))
				expectedHash := hex.EncodeToString(sum[:])
				if strings.Contains(req, expectedHash) {
					_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><authorized/></boinc_gui_rpc_reply>\x03")
				} else {
					_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03")
				}
			case strings.Contains(req, "<get_host_info/>"):
				_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><host_info><p_ncpus>8</p_ncpus><os_name>Linux</os_name></host_info></boinc_gui_rpc_reply>\x03")
			case strings.Contains(req, "<get_state/>"):
				_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><client_state><client_version>8.0.2</client_version></client_state></boinc_gui_rpc_reply>\x03")
			case strings.Contains(req, "<get_cc_status/>"):
				_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><cc_status><task_mode>2</task_mode></cc_status></boinc_gui_rpc_reply>\x03")
			case strings.Contains(req, "<get_disk_usage/>"):
				_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><disk_usage_summary><d_total>1000000</d_total></disk_usage_summary></boinc_gui_rpc_reply>\x03")
			default:
				_, _ = io.WriteString(conn, "<boinc_gui_rpc_reply><unauthorized/></boinc_gui_rpc_reply>\x03")
			}
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	client, err := NewBoincClient(BoincConfig{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("NewBoincClient failed: %v", err)
	}
	defer client.Close()

	// Pre-wire mutating RPC refusals (never touch the socket).
	for _, mutating := range []string{"project_attach", "run_benchmarks", "quit", "set_run_mode", "set_gpu_mode", "unknown_op"} {
		if _, err := client.CallRPC(context.Background(), mutating); err == nil {
			t.Fatalf("expected mutating/unknown RPC %q to fail pre-wire", mutating)
		} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "FORBIDDEN_RUNTIME_ACTION" {
			t.Fatalf("expected FORBIDDEN_RUNTIME_ACTION for %q, got %v", mutating, err)
		}
	}
	if _, err := client.CallRPC(context.Background(), "get_messages"); err == nil {
		t.Fatal("expected non-allowlisted RPC get_messages to fail pre-wire")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "FORBIDDEN_RUNTIME_ACTION" || !strings.Contains(err.Error(), "not in passive allowlist") {
		t.Fatalf("expected FORBIDDEN_RUNTIME_ACTION passive-allowlist refusal for get_messages, got %v", err)
	}

	okAuth, err := client.Authorize(context.Background(), password)
	if err != nil || !okAuth {
		t.Fatalf("Authorize failed: ok=%v err=%v", okAuth, err)
	}

	for _, op := range []string{"get_host_info", "get_state", "get_cc_status", "get_disk_usage"} {
		reply, err := client.CallRPC(context.Background(), op)
		if err != nil {
			t.Fatalf("CallRPC(%s) failed: %v", op, err)
		}
		obs, err := reply.CollectObservation(DefaultSourceID, DefaultDeviceID)
		if err != nil {
			t.Fatalf("CollectObservation(%s) failed: %v", op, err)
		}
		if err := uadrt.ValidateObservationRecord(nil, obs, "user_data"); err != nil {
			t.Fatalf("ValidateObservationRecord(%s) failed: %v", op, err)
		}
	}
	_ = client.Close()
	<-done

	// Bounded <= 2 MiB reply enforcement.
	ovLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ovLn.Close()
	go func() {
		conn, acceptErr := ovLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = readUntilDelimiter(conn, BoincFrameDelimiter)
		chunk := []byte(strings.Repeat("A", 8192))
		for sent := 0; sent < BoincMaxReplyBytes+16384; sent += len(chunk) {
			if _, wErr := conn.Write(chunk); wErr != nil {
				return
			}
		}
	}()
	ovClient, err := NewBoincClient(BoincConfig{
		Host:          "127.0.0.1",
		Port:          ovLn.Addr().(*net.TCPAddr).Port,
		Timeout:       3 * time.Second,
		MaxReplyBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ovClient.Close()
	if _, err := ovClient.CallRPC(context.Background(), "get_host_info"); err == nil {
		t.Fatal("expected oversized BOINC reply to fail closed")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %v", err)
	}
}

func writeServerWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readClientMaskedWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := int(hdr[1] & 0x7F)
	if !masked {
		return 0, nil, fmt.Errorf("client frame must be masked per RFC 6455")
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func TestFahWebSocketLoopbackAndNegativeControls(t *testing.T) {
	// Negative pre-dial checks.
	if _, err := NewFahClient(FahConfig{Endpoint: "ws://127.0.0.1:36330/api/websocket"}); err == nil {
		t.Fatal("expected legacy FAH port 36330 to be blocked pre-dial")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "LEGACY_FAH_V7_PORT_FORBIDDEN" {
		t.Fatalf("expected LEGACY_FAH_V7_PORT_FORBIDDEN, got %v", err)
	}

	if _, err := NewFahClient(FahConfig{Endpoint: "ws://192.0.2.50:7396/api/websocket"}); err == nil {
		t.Fatal("expected non-loopback host to be blocked pre-dial")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "DESTINATION_NOT_ALLOWED" {
		t.Fatalf("expected DESTINATION_NOT_ALLOWED, got %v", err)
	}

	// Positive WS loopback test with PING -> PONG and initial snapshot + CLOSE.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			serverErrCh <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		br := bufio.NewReader(conn)
		reqLine, hdrs, hErr := readWSClientRequest(br)
		if hErr != nil {
			serverErrCh <- hErr
			return
		}
		// RFC 6455 4.1: the opening handshake is "GET <path> HTTP/1.1".
		if reqLine != "GET "+FahBastetPath+" HTTP/1.1" {
			serverErrCh <- fmt.Errorf("unexpected WebSocket request line %q", reqLine)
			return
		}
		wsKey := hdrs["sec-websocket-key"]
		h := sha1.Sum([]byte(wsKey + wsGUID))
		accept := base64.StdEncoding.EncodeToString(h[:])
		resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		if _, wErr := io.WriteString(conn, resp); wErr != nil {
			serverErrCh <- wErr
			return
		}

		// Send PING and expect masked PONG with matching payload.
		if err := writeServerWSFrame(conn, wsOpcodePing, []byte("hb-1")); err != nil {
			serverErrCh <- err
			return
		}
		op, pongPayload, err := readClientMaskedWSFrame(br)
		if err != nil || op != wsOpcodePong || string(pongPayload) != "hb-1" {
			serverErrCh <- fmt.Errorf("expected masked PONG 'hb-1', got op=0x%x payload=%q err=%v", op, string(pongPayload), err)
			return
		}

		snapshotJSON := `{
			"info": {"version": "8.5.4", "os": "linux", "cpus": 16},
			"gpus": {"gpu0": {"vendor": "AMD", "supported": true}},
			"groups": {"": {"config": {"paused": true}}},
			"config": {"idle": false},
			"units": []
		}`
		if err := writeServerWSFrame(conn, wsOpcodeText, []byte(snapshotJSON)); err != nil {
			serverErrCh <- err
			return
		}

		// Expect client CLOSE frame.
		op, _, err = readClientMaskedWSFrame(br)
		if err != nil || op != wsOpcodeClose {
			serverErrCh <- fmt.Errorf("expected CLOSE frame, got op=0x%x err=%v", op, err)
			return
		}
		serverErrCh <- nil
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	client, err := NewFahClient(FahConfig{
		Endpoint: fmt.Sprintf("ws://127.0.0.1:%d/api/websocket", port),
		Origin:   "http://127.0.0.1",
		Timeout:  3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewFahClient failed: %v", err)
	}

	// Refuses sending client cmd frames.
	if err := client.SendCommand(map[string]any{"cmd": "state", "state": "fold"}); err == nil {
		t.Fatal("expected SendCommand to fail closed")
	}
	if err := client.SendText(`{"cmd":"config"}`); err == nil {
		t.Fatal("expected SendText to fail closed")
	}

	res, err := client.Observe(context.Background())
	if err != nil {
		t.Fatalf("Observe failed: %v", err)
	}
	if srvErr := <-serverErrCh; srvErr != nil {
		t.Fatalf("WS server error: %v", srvErr)
	}
	if res.DiscoveryState != "ready" || res.PingsAnswered != 1 || !res.ClosedCleanly {
		t.Fatalf("unexpected FahResult: %+v", res)
	}
	if res.Snapshot == nil || res.Snapshot.Info["version"] != "8.5.4" || res.Snapshot.GPUs == nil || res.Snapshot.Groups == nil || res.Snapshot.Config == nil || res.Snapshot.Units == nil {
		t.Fatalf("missing snapshot branches: %+v", res.Snapshot)
	}
	obs, err := res.CollectObservation(DefaultSourceID, DefaultDeviceID)
	if err != nil {
		t.Fatalf("CollectObservation failed: %v", err)
	}
	if err := uadrt.ValidateObservationRecord(nil, obs, "user_data"); err != nil {
		t.Fatalf("ValidateObservationRecord failed: %v", err)
	}

	// HTTP 403 Origin rejection -> permission_denied.
	ln403, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln403.Close()
	go func() {
		conn, acceptErr := ln403.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _, _ = readWSClientRequest(bufio.NewReader(conn))
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	}()
	c403, err := NewFahClient(FahConfig{
		Endpoint: fmt.Sprintf("ws://127.0.0.1:%d/api/websocket", ln403.Addr().(*net.TCPAddr).Port),
		Origin:   "https://untrusted.example",
		Timeout:  3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	res403, err403 := c403.Observe(context.Background())
	if err403 == nil || res403 == nil || res403.DiscoveryState != "permission_denied" {
		t.Fatalf("expected permission_denied on 403 Origin, got res=%+v err=%v", res403, err403)
	}
}

func TestFleetTLS13LoopbackAndNegativeControls(t *testing.T) {
	const secretToken = "fleet-bearer-token-do-not-leak-9988"

	var redirectFollowed atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/fleet/hosts":
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
				http.Error(w, "tls 1.3 required", http.StatusUpgradeRequired)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hosts":[{"uuid":"00000000-0000-4000-8000-000000000301","platform":"linux"}]}`))
		case "/api/v1/fleet/redirect":
			http.Redirect(w, r, "/api/v1/fleet/redirected-target", http.StatusFound)
		case "/api/v1/fleet/redirected-target":
			redirectFollowed.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/v1/fleet/echo-err":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, "rejected auth header %s", r.Header.Get("Authorization"))
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()

	cert := srv.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	derPin := LeafCertDERPin(cert)
	spkiPin := LeafCertSPKIPin(cert)

	// Positive round-trip with DER pin AND SPKI pin.
	for _, pin := range []string{derPin, spkiPin} {
		client, err := NewFleetClient(FleetConfig{
			Timeout:          3 * time.Second,
			LoopbackOnly:     true,
			RootCAs:          pool,
			PinnedLeafSHA256: pin,
			BearerToken:      secretToken,
		})
		if err != nil {
			t.Fatalf("NewFleetClient failed: %v", err)
		}
		resp, err := client.Get(context.Background(), srv.URL+"/api/v1/fleet/hosts", nil)
		if err != nil {
			t.Fatalf("Fleet GET failed with pin %s: %v", pin, err)
		}
		if resp.StatusCode != 200 || resp.TLSVersion != "TLSv1.3" {
			t.Fatalf("unexpected FleetResponse: %+v", resp)
		}
		obs, err := resp.CollectObservation(DefaultSourceID, DefaultDeviceID)
		if err != nil {
			t.Fatalf("Fleet CollectObservation failed: %v", err)
		}
		if err := uadrt.ValidateObservationRecord(nil, obs, "user_data"); err != nil {
			t.Fatalf("ValidateObservationRecord failed: %v", err)
		}
	}

	client, err := NewFleetClient(FleetConfig{
		Timeout:          3 * time.Second,
		LoopbackOnly:     true,
		RootCAs:          pool,
		PinnedLeafSHA256: derPin,
		BearerToken:      secretToken,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Non-GET refused pre-wire.
	if _, err := client.Do(context.Background(), http.MethodPost, srv.URL+"/api/v1/fleet/hosts", nil); err == nil {
		t.Fatal("expected POST to be refused")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "PROHIBITED_WRITE" {
		t.Fatalf("expected PROHIBITED_WRITE, got %v", err)
	}

	// Prohibited Fleet path refused pre-wire.
	if _, err := client.Get(context.Background(), srv.URL+"/api/v1/fleet/enroll_secret", nil); err == nil {
		t.Fatal("expected prohibited path to be refused")
	}

	// Redirect 3xx fails closed without following.
	if _, err := client.Get(context.Background(), srv.URL+"/api/v1/fleet/redirect", nil); err == nil {
		t.Fatal("expected 3xx redirect to fail closed")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "REDIRECT_PROHIBITED" {
		t.Fatalf("expected REDIRECT_PROHIBITED, got %v", err)
	}
	if redirectFollowed.Load() {
		t.Fatal("redirect target must never be requested")
	}

	// Authorization header scrubbed on errors.
	_, err = client.Get(context.Background(), srv.URL+"/api/v1/fleet/echo-err", nil)
	if err == nil {
		t.Fatal("expected 401 error")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("bearer token leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in scrubbed error, got: %v", err)
	}

	// Cert pin mismatch fails closed.
	badPinClient, err := NewFleetClient(FleetConfig{
		Timeout:          3 * time.Second,
		LoopbackOnly:     true,
		RootCAs:          pool,
		PinnedLeafSHA256: strings.Repeat("0", 64),
		BearerToken:      secretToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badPinClient.Get(context.Background(), srv.URL+"/api/v1/fleet/hosts", nil); err == nil {
		t.Fatal("expected cert pin mismatch to fail closed")
	} else if ce, ok := err.(*CollectorError); !ok || ce.Code != "TLS_ERROR" {
		t.Fatalf("expected TLS_ERROR on pin mismatch, got %v", err)
	} else if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("token leaked on TLS error: %v", err)
	}
}

func TestOsqueryRunnerAndNegativeControls(t *testing.T) {
	var invoked int
	stubRunner := func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		invoked++
		t.Setenv("GO_WANT_OSQUERY_HELPER", "1")
		return DefaultOsqueryRunner(ctx, os.Args[0], args...)
	}

	runner := NewOsqueryRunner(OsqueryConfig{
		Binary: os.Args[0],
		Runner: stubRunner,
	})

	// Negative SQL tests MUST be blocked pre-execution (invoked == 0).
	disallowed := []string{
		"ATTACH DATABASE '/tmp/x.db' AS x",
		"PRAGMA table_info(system_info)",
		"INSERT INTO system_info VALUES ('h')",
		"UPDATE system_info SET hostname='bad'",
		"DELETE FROM system_info",
		"DROP TABLE system_info",
		"SELECT hostname FROM system_info UNION SELECT name FROM apps",
		"SELECT hostname FROM system_info -- comment",
		"SELECT hostname FROM system_info; SELECT model FROM cpu_info",
		"SELECT * FROM processes",
		"SELECT hardware_serial FROM system_info",
		"SELECT hostname FROM unapproved_table",
	}
	for _, sql := range disallowed {
		if _, err := runner.RunQuery(context.Background(), sql, DefaultSourceID, DefaultDeviceID); err == nil {
			t.Fatalf("expected disallowed SQL %q to fail", sql)
		}
	}
	if invoked != 0 {
		t.Fatalf("disallowed SQL must never invoke osqueryi; invoked=%d", invoked)
	}

	// Positive query & pack via real subprocess test helper.
	res, err := runner.RunQuery(
		context.Background(),
		"SELECT hostname, cpu_brand, hardware_model FROM system_info LIMIT 1",
		DefaultSourceID,
		DefaultDeviceID,
	)
	if err != nil {
		t.Fatalf("RunQuery failed: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0]["hostname"] != "synthetic-node-01" {
		t.Fatalf("unexpected osquery rows: %+v", res.Rows)
	}
	if !res.Partial || len(res.DroppedColumns) != 1 || res.DroppedColumns[0] != "hardware_serial" {
		t.Fatalf("expected hardware_serial to be dropped, got partial=%v dropped=%v", res.Partial, res.DroppedColumns)
	}
	for _, obs := range res.Observations {
		if err := uadrt.ValidateObservationRecord(nil, obs, "user_data"); err != nil {
			t.Fatalf("ValidateObservationRecord failed: %v", err)
		}
	}

	packRes, err := runner.RunPack(
		context.Background(),
		map[string]string{
			"host": "SELECT hostname, cpu_brand FROM system_info LIMIT 1",
			"cpu":  "SELECT model, number_of_cores FROM cpu_info LIMIT 1",
		},
		DefaultSourceID,
		DefaultDeviceID,
	)
	if err != nil || len(packRes) != 2 {
		t.Fatalf("RunPack failed: len=%d err=%v", len(packRes), err)
	}
}

func TestUploaderLoopbackAndNegativeControls(t *testing.T) {
	const bearerSecret = "uploader-secret-token-4455"
	var seenIdemKey string
	var serverHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHits.Add(1)
		switch r.URL.Path {
		case UploadRoute:
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			seenIdemKey = r.Header.Get("Idempotency-Key")
			if seenIdemKey == "" {
				http.Error(w, "missing Idempotency-Key", http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			if _, checkErr := uadrt.CheckBatchBytes(raw); checkErr != nil {
				http.Error(w, checkErr.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"receipt":{"status":"accepted"}}`))
		case "/redirect" + UploadRoute:
			http.Redirect(w, r, UploadRoute, http.StatusTemporaryRedirect)
		case "/err" + UploadRoute:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, "bad token %s", r.Header.Get("Authorization"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uploader, err := NewBatchUploader(UploaderConfig{
		EndpointURL:  srv.URL,
		LoopbackOnly: true,
		BearerToken:  bearerSecret,
	})
	if err != nil {
		t.Fatalf("NewBatchUploader failed: %v", err)
	}

	// Negative pre-send checks (serverHits must stay 0).
	optInTrue := true
	badOptIn := BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInTrue,
		Observations: []map[string]any{testObservation(0)},
	}
	if _, err := uploader.UploadBatch(context.Background(), badOptIn, ""); err == nil {
		t.Fatal("expected compute_opt_in=true to fail pre-send")
	}

	optInFalse := false
	ctrlObs := testObservation(0)
	ctrlObs["raw_value"] = map[string]any{"nested": map[string]any{"workload_started": true}}
	if _, err := uploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: []map[string]any{ctrlObs},
	}, ""); err == nil {
		t.Fatal("expected forbidden control key to fail pre-send")
	}

	// > 500 records blocked pre-send.
	many := make([]map[string]any, MaxBatchRecords+1)
	for i := range many {
		many[i] = testObservation(i)
	}
	if _, err := uploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: many,
	}, ""); err == nil {
		t.Fatal("expected 501 records to fail pre-send")
	}

	// > MAX_BATCH_BYTES blocked pre-send.
	hugeObs := testObservation(0)
	hugeObs["raw_value"] = map[string]any{"padding": strings.Repeat("x", MaxBatchBytes+64)}
	if _, err := uploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: []map[string]any{hugeObs},
	}, ""); err == nil {
		t.Fatal("expected oversized batch to fail pre-send")
	}

	if serverHits.Load() != 0 {
		t.Fatalf("invalid batches must be rejected pre-send without hitting server; hits=%d", serverHits.Load())
	}

	// Positive upload round-trip.
	receipt, err := uploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: []map[string]any{testObservation(0)},
	}, "idem-key-test-001")
	if err != nil {
		t.Fatalf("UploadBatch failed: %v", err)
	}
	if receipt.StatusCode != http.StatusAccepted || seenIdemKey != "idem-key-test-001" || receipt.RecordCount != 1 {
		t.Fatalf("unexpected receipt: %+v seenIdemKey=%q", receipt, seenIdemKey)
	}

	// Redirect fails closed.
	redirUploader, err := NewBatchUploader(UploaderConfig{
		EndpointURL:  srv.URL + "/redirect" + UploadRoute,
		LoopbackOnly: true,
		BearerToken:  bearerSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redirUploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: []map[string]any{testObservation(0)},
	}, ""); err == nil {
		t.Fatal("expected redirect on upload to fail closed")
	}

	// Error scrubs Bearer token.
	errUploader, err := NewBatchUploader(UploaderConfig{
		EndpointURL:  srv.URL + "/err" + UploadRoute,
		LoopbackOnly: true,
		BearerToken:  bearerSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = errUploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000900",
		ComputeOptIn: &optInFalse,
		Observations: []map[string]any{testObservation(0)},
	}, "")
	if err == nil {
		t.Fatal("expected 401 error")
	}
	if strings.Contains(err.Error(), bearerSecret) {
		t.Fatalf("uploader leaked bearer token: %v", err)
	}

	// Unpinned HTTPS uploader still installs TLS 1.3 VerifyConnection guard.
	httpsUploader, err := NewBatchUploader(UploaderConfig{
		EndpointURL:  "https://127.0.0.1:8443" + UploadRoute,
		LoopbackOnly: true,
	})
	if err != nil {
		t.Fatalf("NewBatchUploader https unpinned failed: %v", err)
	}
	ht, ok := httpsUploader.client.Transport.(*http.Transport)
	if !ok || ht.TLSClientConfig == nil || ht.TLSClientConfig.VerifyConnection == nil {
		t.Fatal("expected HTTPS uploader without pin to still set TLS 1.3 VerifyConnection")
	}
	if ht.TLSClientConfig.MinVersion != tls.VersionTLS13 || ht.TLSClientConfig.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("expected HTTPS uploader to pin TLS 1.3 only, got min=%#x max=%#x", ht.TLSClientConfig.MinVersion, ht.TLSClientConfig.MaxVersion)
	}
	// Exercise the guard itself: a TLS 1.2 session is refused, a TLS 1.3 session is accepted.
	if err := ht.TLSClientConfig.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS12}); err == nil {
		t.Fatal("expected unpinned HTTPS VerifyConnection to refuse a TLS 1.2 session")
	}
	if err := ht.TLSClientConfig.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13}); err != nil {
		t.Fatalf("expected unpinned HTTPS VerifyConnection to accept a TLS 1.3 session, got %v", err)
	}
}

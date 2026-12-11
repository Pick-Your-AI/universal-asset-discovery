package collectors

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// uploadWithResponse sends a two-record batch to a stub server that always
// answers with the given status and body.
func uploadWithResponse(t *testing.T, status int, body string) (*UploadReceipt, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	uploader, err := NewBatchUploader(UploaderConfig{EndpointURL: srv.URL, LoopbackOnly: true})
	if err != nil {
		t.Fatalf("NewBatchUploader failed: %v", err)
	}
	optIn := false
	return uploader.UploadBatch(context.Background(), BatchPayload{
		BatchVersion: BatchVersion,
		BatchID:      "00000000-0000-4000-8000-000000000901",
		ComputeOptIn: &optIn,
		Observations: []map[string]any{testObservation(0), testObservation(1)},
	}, "idem-counts-test")
}

func receiptBody(accepted, duplicate, conflict, rejected string) string {
	return `{"receipt":{"batch_id":"00000000-0000-4000-8000-000000000901","counts":{` +
		`"accepted":` + accepted + `,"duplicate":` + duplicate +
		`,"conflict":` + conflict + `,"rejected":` + rejected + `}},"records":[]}`
}

func requireCollectorCode(t *testing.T, err error, code string) *CollectorError {
	t.Helper()
	var ce *CollectorError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *CollectorError %s, got %v", code, err)
	}
	if ce.Code != code {
		t.Fatalf("expected code %s, got %s (%s)", code, ce.Code, ce.Reason)
	}
	return ce
}

func TestUploaderCountsAllAcceptedIsSuccess(t *testing.T) {
	receipt, err := uploadWithResponse(t, http.StatusAccepted, receiptBody("2", "0", "0", "0"))
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if receipt.Counts == nil || *receipt.Counts != (UploadCounts{Accepted: 2}) {
		t.Fatalf("unexpected counts: %+v", receipt.Counts)
	}
}

func TestUploaderCountsDuplicatesAreSuccess(t *testing.T) {
	// A retry of a batch that the server already stored returns duplicates.
	receipt, err := uploadWithResponse(t, http.StatusAccepted, receiptBody("1", "1", "0", "0"))
	if err != nil {
		t.Fatalf("expected duplicates to be success, got %v", err)
	}
	if receipt.Counts.Duplicate != 1 || receipt.Counts.Accepted != 1 {
		t.Fatalf("unexpected counts: %+v", receipt.Counts)
	}
}

func TestUploaderCountsAllRejectedFails(t *testing.T) {
	receipt, err := uploadWithResponse(t, http.StatusAccepted, receiptBody("0", "0", "0", "2"))
	ce := requireCollectorCode(t, err, "RECORDS_REJECTED")
	if ce.StatusCode != http.StatusAccepted {
		t.Fatalf("expected status 202 on error, got %d", ce.StatusCode)
	}
	if !strings.Contains(ce.Reason, "2 of 2") || !strings.Contains(ce.Reason, "rejected=2") {
		t.Fatalf("reason does not give the counts: %q", ce.Reason)
	}
	if receipt == nil || receipt.Counts == nil || receipt.Counts.Rejected != 2 {
		t.Fatalf("expected receipt with counts alongside the error, got %+v", receipt)
	}
	if receipt.ResponseBody == nil {
		t.Fatal("expected the parsed response body on the receipt")
	}
}

func TestUploaderCountsPartialRejectFails(t *testing.T) {
	_, err := uploadWithResponse(t, http.StatusAccepted, receiptBody("1", "0", "0", "1"))
	ce := requireCollectorCode(t, err, "RECORDS_REJECTED")
	if !strings.Contains(ce.Reason, "1 of 2") {
		t.Fatalf("unexpected reason: %q", ce.Reason)
	}
}

func TestUploaderCountsConflictFails(t *testing.T) {
	_, err := uploadWithResponse(t, http.StatusAccepted, receiptBody("1", "0", "1", "0"))
	ce := requireCollectorCode(t, err, "RECORDS_REJECTED")
	if !strings.Contains(ce.Reason, "conflict=1") {
		t.Fatalf("unexpected reason: %q", ce.Reason)
	}
}

func TestUploaderCountsInvalidReceiptFailsClosed(t *testing.T) {
	cases := map[string]string{
		"empty body":        ``,
		"not json":          `accepted`,
		"no receipt":        `{"status":"ok"}`,
		"no counts":         `{"receipt":{"status":"accepted"}}`,
		"missing field":     `{"receipt":{"counts":{"accepted":2,"duplicate":0,"conflict":0}}}`,
		"negative count":    receiptBody("3", "0", "0", "-1"),
		"fractional count":  receiptBody("1.5", "0.5", "0", "0"),
		"string count":      receiptBody(`"2"`, "0", "0", "0"),
		"total too small":   receiptBody("1", "0", "0", "0"),
		"total too large":   receiptBody("3", "0", "0", "0"),
		"counts not object": `{"receipt":{"counts":[2,0,0,0]}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			receipt, err := uploadWithResponse(t, http.StatusAccepted, body)
			ce := requireCollectorCode(t, err, "RECEIPT_INVALID")
			if ce.StatusCode != http.StatusAccepted {
				t.Fatalf("expected status 202 on error, got %d", ce.StatusCode)
			}
			if receipt == nil || receipt.Counts != nil {
				t.Fatalf("expected receipt without counts, got %+v", receipt)
			}
		})
	}
}

func TestUploaderNon2xxStillReturnsNoReceipt(t *testing.T) {
	receipt, err := uploadWithResponse(t, http.StatusBadRequest, `{"error":{"code":"malformed_batch"}}`)
	requireCollectorCode(t, err, "UPLOAD_REJECTED")
	if receipt != nil {
		t.Fatalf("expected nil receipt for non-2xx, got %+v", receipt)
	}
}

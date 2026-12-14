package main

import (
	"context"
	"errors"
	"testing"
)

// m21: a malformed webhook URL is a CONFIG error, classified permanent —
// retrying it burns 3 attempts + the FIFO stall + the outer retry window
// on a request that can never be built.
// History: docs/DECISIONS.md -> m-batch-20261214-m21-permanent-urlerr.
func TestM21PermanentUrlErr(t *testing.T) {
	pw := &ProbeWorker{}
	// A space in the URL: http.NewRequestWithContext fails to parse it.
	_, _, _, err := pw.doWebhookPost(context.Background(), "http://exa mple.invalid", []byte("{}"))
	if err == nil {
		t.Fatal("malformed URL accepted")
	}
	var pe *permanentDeliveryError
	if !errors.As(err, &pe) {
		t.Fatalf("malformed URL not classified permanent: %v", err)
	}
}

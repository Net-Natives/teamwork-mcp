package mcphttp_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/teamwork/mcp/pkg/mcphttp"
)

// TestLogRedactsPresignedURLsInResponses covers a tool result carrying a signed
// storage URL, such as an upload or download link, on its way to the request
// log: the URL is a credential for as long as it lives.
func TestLogRedactsPresignedURLsInResponses(t *testing.T) {
	const signed = "https://storage.example.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAEXAMPLE%2F20260826%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260826T120000Z&X-Amz-Expires=900&X-Amz-Signature=deadbeefcafe"
	result, err := json.Marshal(map[string]string{"download_url": signed})
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{"content": []map[string]string{{"type": "text", "text": string(result)}}},
	})
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	var logged bytes.Buffer
	handler := mcphttp.Log(slog.New(slog.NewTextHandler(&logged, nil)), nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`)))

	output := logged.String()
	if output == "" {
		t.Fatal("expected the request to be logged")
	}
	for _, secret := range []string{"AKIAEXAMPLE", "deadbeefcafe"} {
		if strings.Contains(output, secret) {
			t.Errorf("expected %q to be redacted from the log, got %q", secret, output)
		}
	}
	// The client still receives the URL whole.
	if !strings.Contains(recorder.Body.String(), "deadbeefcafe") {
		t.Error("expected the response itself to be left alone")
	}
}

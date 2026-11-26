package presigned_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/teamwork/mcp/pkg/presigned"
)

func TestIsURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{{
		name: "signature v4",
		raw:  "https://storage.example.com/tf_1a2b.md?X-Amz-Signature=deadbeef&X-Amz-SignedHeaders=host",
		want: true,
	}, {
		name: "signature v2",
		raw:  "https://storage.example.com/tf_1a2b.md?AWSAccessKeyId=AKIAEXAMPLE&Signature=deadbeef",
		want: true,
	}, {
		name: "api request",
		raw:  "https://example.com/projects/api/v3/tasks.json?pageSize=50",
		want: false,
	}, {
		// The step that asks for the URL is an ordinary API call, so it keeps
		// being rerouted and logged like one.
		name: "reservation request",
		raw:  "https://example.com/projects/api/v1/pendingfiles/presignedurl.json?fileName=plan.md&fileSize=7",
		want: false,
	}, {
		name: "no query",
		raw:  "https://example.com/projects/api/v3/tasks.json",
		want: false,
	}, {
		name: "empty parameter",
		raw:  "https://storage.example.com/tf_1a2b.md?X-Amz-Signature=",
		want: false,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("failed to parse %q: %v", tt.raw, err)
			}
			if got := presigned.IsURL(parsed); got != tt.want {
				t.Errorf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestIsURLHandlesNil(t *testing.T) {
	if presigned.IsURL(nil) {
		t.Error("expected a nil URL not to be pre-signed")
	}
}

func TestRedactSignatures(t *testing.T) {
	payload := `{"ref":"tf_1a2b","url":"https://storage.example.com/tf_1a2b.md?` +
		`X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20260817%2Feu-west-1&` +
		`X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeefcafe"}`

	got := string(presigned.RedactSignatures([]byte(payload)))

	for _, secret := range []string{"deadbeefcafe", "AKIAEXAMPLE"} {
		if strings.Contains(got, secret) {
			t.Errorf("expected %s to be redacted, got %q", secret, got)
		}
	}
	// What identifies the upload has to survive, or the log cannot be followed.
	for _, want := range []string{"storage.example.com/tf_1a2b.md", `"ref":"tf_1a2b"`, "X-Amz-SignedHeaders=host"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %s to survive, got %q", want, got)
		}
	}
}

func TestRedactSignaturesLeavesOtherPayloadsAlone(t *testing.T) {
	// The scan is skipped when no signature parameter is named, so an ordinary
	// body must come back byte for byte.
	payload := []byte(`{"task":{"name":"example","description":"a signature is not the same as Signature="}}`)

	if got := presigned.RedactSignatures(payload); string(got) != string(payload) {
		t.Errorf("expected the payload unchanged, got %q", string(got))
	}
}

// TestRedactSignaturesInsideJSON covers a URL as Go's JSON encoder writes it,
// with "&" escaped as \u0026, which is how a tool result carrying one reaches
// the request log. Every parameter after the first would otherwise survive.
func TestRedactSignaturesInsideJSON(t *testing.T) {
	const raw = "https://storage.example.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAEXAMPLE%2F20260826%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260826T120000Z&X-Amz-Expires=900&X-Amz-Signature=deadbeefcafe"
	encoded, err := json.Marshal(map[string]string{"download_url": raw})
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}
	// Encoded once more, as a tool result's text inside the JSON-RPC response.
	twice, err := json.Marshal(map[string]string{"text": string(encoded)})
	if err != nil {
		t.Fatalf("failed to encode: %v", err)
	}

	for name, body := range map[string][]byte{"once": encoded, "twice": twice} {
		if !strings.Contains(string(body), `\u0026`) {
			t.Fatalf("%s: expected the encoder to escape &, got %s", name, body)
		}
		redacted := string(presigned.RedactSignatures(body))
		for _, secret := range []string{"AKIAEXAMPLE", "deadbeefcafe"} {
			if strings.Contains(redacted, secret) {
				t.Errorf("%s: expected %q to be redacted, got %s", name, secret, redacted)
			}
		}
		if !strings.Contains(redacted, "storage.example.com/report.pdf") {
			t.Errorf("%s: expected the object to stay identifiable, got %s", name, redacted)
		}
	}
}

func TestExpiresAt(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want time.Time
	}{{
		name: "signature v4",
		raw:  "https://storage.example.com/f?X-Amz-Date=20260826T120000Z&X-Amz-Expires=900&X-Amz-Signature=x",
		want: time.Date(2026, 8, 26, 12, 15, 0, 0, time.UTC),
	}, {
		name: "signature v2",
		raw:  "https://storage.example.com/f?AWSAccessKeyId=x&Expires=1787745600&Signature=x",
		want: time.Unix(1787745600, 0).UTC(),
	}, {
		name: "v4 without a lifetime",
		raw:  "https://storage.example.com/f?X-Amz-Date=20260826T120000Z&X-Amz-Signature=x",
	}, {
		name: "unsigned",
		raw:  "https://storage.example.com/f",
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("failed to parse: %v", err)
			}
			if got := presigned.ExpiresAt(u); !got.Equal(tt.want) {
				t.Errorf("expected %v, got %v", tt.want, got)
			}
		})
	}
	if got := presigned.ExpiresAt(nil); !got.IsZero() {
		t.Errorf("expected the zero time for a nil URL, got %v", got)
	}
}

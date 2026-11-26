package network_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/teamwork/mcp/pkg/network"
	"github.com/teamwork/mcp/pkg/twctx"
)

// TestCheckRedirectStopsOnlyWhenAsked pins both halves of the policy on one
// client: a marked request gets the redirect back, any other follows it.
func TestCheckRedirectStopsOnlyWhenAsked(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetHits++
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/file", http.StatusFound)
	}))
	defer redirector.Close()

	client := &http.Client{CheckRedirect: network.CheckRedirect}
	get := func(ctx context.Context) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, redirector.URL, nil)
		if err != nil {
			t.Fatalf("failed to build the request: %v", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = resp.Body.Close()
		return resp
	}

	resp := get(twctx.WithoutRedirects(context.Background()))
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != target.URL+"/file" {
		t.Errorf("expected the redirect itself, got %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if targetHits != 0 {
		t.Fatalf("expected the target not to be fetched, got %d requests", targetHits)
	}

	if resp := get(context.Background()); resp.StatusCode != http.StatusOK || targetHits != 1 {
		t.Errorf("expected an unmarked request to follow the redirect, got %d with %d target hits",
			resp.StatusCode, targetHits)
	}
}

// TestCheckRedirectKeepsTheDefaultLimit makes sure installing the policy did
// not lift the ten-redirect limit net/http applies without one.
func TestCheckRedirectKeepsTheDefaultLimit(t *testing.T) {
	via := make([]*http.Request, 10)
	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	if err := network.CheckRedirect(req, via); err == nil {
		t.Error("expected an error after ten redirects")
	}
	if err := network.CheckRedirect(req, via[:9]); err != nil {
		t.Errorf("expected the tenth redirect to be followed, got %v", err)
	}
}

package network

import (
	"errors"
	"net/http"

	"github.com/teamwork/mcp/pkg/twctx"
)

// maxRedirects is the limit net/http applies when a client sets no
// CheckRedirect of its own, kept so that installing CheckRedirect changes
// nothing for a request that follows redirects.
const maxRedirects = 10

// CheckRedirect is an http.Client CheckRedirect that stops at the first
// redirect for a request whose context was marked with twctx.WithoutRedirects,
// answering the caller with the 3xx response itself, and otherwise follows
// redirects exactly as the default policy does.
//
// The decision is per request because one client carries every Teamwork call:
// following stays the default, and only a tool whose result is the redirect
// target opts out.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if !twctx.FollowsRedirects(req.Context()) {
		return http.ErrUseLastResponse
	}
	if len(via) >= maxRedirects {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

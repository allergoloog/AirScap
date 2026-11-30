package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// paperlessTestResult is what the "Test connection" button shows.
type paperlessTestResult struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`              // ok, invalid_url, unreachable, timeout, unauthorized, forbidden, not_paperless, http_error
	Status  int    `json:"status,omitempty"`  // HTTP status from Paperless, if any
	Version string `json:"version,omitempty"` // Paperless-ngx version, if reported
	Detail  string `json:"detail,omitempty"`  // technical detail for the log line in the UI
}

// testPaperless checks that baseURL points at a Paperless-ngx instance and
// that token is accepted. It asks for one document, which needs the same
// API access as uploading and changes nothing.
func testPaperless(ctx context.Context, client *http.Client, baseURL, token string) paperlessTestResult {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return paperlessTestResult{Code: "invalid_url", Detail: "use an address like http://192.168.1.10:8000"}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/documents/?page_size=1&fields=id", nil)
	if err != nil {
		return paperlessTestResult{Code: "invalid_url", Detail: err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return paperlessTestResult{Code: "timeout", Detail: err.Error()}
		}
		return paperlessTestResult{Code: "unreachable", Detail: err.Error()}
	}
	defer resp.Body.Close()

	res := paperlessTestResult{Status: resp.StatusCode, Version: resp.Header.Get("X-Version")}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		res.Code = "unauthorized"
	case resp.StatusCode == http.StatusForbidden:
		res.Code = "forbidden"
	case resp.StatusCode == http.StatusNotFound:
		res.Code = "not_paperless"
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		// Paperless answers with a paginated list; anything else is not Paperless.
		var page struct {
			Count *int `json:"count"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&page); err != nil || page.Count == nil {
			res.Code = "not_paperless"
			return res
		}
		res.OK = true
		res.Code = "ok"
	default:
		res.Code = "http_error"
		res.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return res
}

func (h *handler) handlePaperlessTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// The browser never has the stored token; an empty one means "use the saved token".
	token := req.Token
	if token == "" {
		token = h.settings.Get().PaperlessToken
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res := testPaperless(ctx, &http.Client{}, req.URL, token)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

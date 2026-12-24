package fbhttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// burnPostHandler mints a one-time download link for a file or directory by
// calling the local burnd sidecar (https://127.0.0.1:8099-style loopback service).
// Directories are archived into a temporary zip snapshot by burnd.
// It is configured entirely through environment variables:
//
//	FILEBROWSER_BURN_URL  base URL of burnd, e.g. http://172.17.0.1:8099
//	FILEBROWSER_BURN_KEY  shared secret for burnd's admin API
//
// When either is unset the endpoint returns 404, i.e. the feature is off.
var burnPostHandler = withPermShare(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	burnURL := strings.TrimRight(os.Getenv("FILEBROWSER_BURN_URL"), "/")
	burnKey := os.Getenv("FILEBROWSER_BURN_KEY")
	if burnURL == "" || burnKey == "" {
		return http.StatusNotFound, nil
	}

	// Same validation as sharePostHandler: only paths that currently exist and
	// are inside the user's scope may be linked. Directories are archived by burnd.
	if _, err := d.user.Fs.Stat(r.URL.Path); err != nil {
		return errToStatus(err), err
	}

	reqBody := map[string]interface{}{
		"path": filepath.Clean(d.user.FullPath(r.URL.Path)),
	}
	if ttl := r.URL.Query().Get("ttl"); ttl != "" {
		secs, err := strconv.Atoi(ttl)
		if err != nil || secs <= 0 {
			return http.StatusBadRequest, fmt.Errorf("invalid ttl: %q", ttl)
		}
		reqBody["ttl"] = secs
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	req, err := http.NewRequest(http.MethodPost, burnURL+"/_admin/mint", bytes.NewReader(payload))
	if err != nil {
		return http.StatusInternalServerError, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Burn-Key", burnKey)

	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return http.StatusBadGateway, fmt.Errorf("burnd unreachable: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if resp.StatusCode != http.StatusOK {
		status := http.StatusBadGateway
		switch resp.StatusCode {
		case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusInsufficientStorage:
			status = resp.StatusCode
		}
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errResp) == nil && errResp.Error != "" {
			return status, fmt.Errorf("%s", errResp.Error)
		}
		return status, fmt.Errorf("burnd mint failed: %s", strings.TrimSpace(string(raw)))
	}

	var mintResp struct {
		URL   string `json:"url"`
		DlURL string `json:"dl_url"`
	}
	if err := json.Unmarshal(raw, &mintResp); err != nil {
		return http.StatusBadGateway, fmt.Errorf("bad burnd response: %w", err)
	}

	return renderJSON(w, r, mintResp)
})

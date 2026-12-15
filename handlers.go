package antivirus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/localitas/localitas-go"
	"github.com/localitas/localitas-go/httputil"
)

type handler struct {
	app *App
}

// scanOwners are whose scans a caller sees: their own, and for an admin
// also the nightly system scans.
func scanOwners(r *http.Request) []string {
	owners := []string{client.GetUserID(r.Context())}
	if client.HasScope(client.GetScope(r.Context()), client.ScopeAdmin) {
		owners = append(owners, SystemOwner)
	}
	return owners
}

func (h *handler) handleScan(w http.ResponseWriter, r *http.Request) {
	userID := client.GetUserID(r.Context())

	r.ParseMultipartForm(100 << 20)
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "file is required")
		return
	}
	defer file.Close()

	tmpFile, err := os.CreateTemp("", "antivirus-scan-*"+filepath.Ext(header.Filename))
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "create temp file: %v", err)
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	written, err := io.Copy(tmpFile, file)
	if err != nil {
		tmpFile.Close()
		writeErr(w, r, http.StatusInternalServerError, "write temp file: %v", err)
		return
	}
	tmpFile.Close()

	start := time.Now()
	scanFile, err := os.Open(tmpPath)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "open for scan: %v", err)
		return
	}

	clean, threatName, scanErr := h.app.Scanner.ScanStream(scanFile)
	scanFile.Close()
	duration := time.Since(start).Milliseconds()

	if scanErr != nil {
		writeErr(w, r, http.StatusInternalServerError, "scan failed: %v", scanErr)
		return
	}

	verdict := "clean"
	if !clean {
		verdict = "infected"
	}

	result, err := h.app.Store.RecordScan(r.Context(), userID, header.Filename, written, verdict, threatName, tmpPath, duration)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "record scan: %v", err)
		return
	}

	writeJSON(w, r, http.StatusOK, result)
}

// ScanFolderRequest is the body of POST /api/scan-folder: the host
// folders, holding people's files, that clamd scans.
type ScanFolderRequest struct {
	Folders []string `json:"folders"`
}

// ScanFolderResult is what a folder scan found: how many folders clamd
// scanned, and each threat it found, recorded.
type ScanFolderResult struct {
	Folders int           `json:"folders"`
	Results []*ScanResult `json:"results"`
}

// doScanFolder has clamd, which runs on the host, scan each folder: the
// app's container holds no host files, so it walks none. What clamd finds
// is recorded; a folder clamd cannot read fails the scan.
func (h *handler) doScanFolder(ctx context.Context, userID string, folders []string) (ScanFolderResult, error) {
	results := make([]*ScanResult, 0)
	for _, folder := range folders {
		found, err := h.app.Scanner.ContScanPath(folder)
		if err != nil {
			return ScanFolderResult{}, fmt.Errorf("scan %s: %w", folder, err)
		}
		for _, f := range found {
			if f.Clean {
				continue
			}
			result, err := h.app.Store.RecordScan(ctx, userID, filepath.Base(f.Path), 0, "infected", f.ThreatName, f.Path, 0)
			if err != nil {
				return ScanFolderResult{}, fmt.Errorf("record the threat in %s: %w", f.Path, err)
			}
			results = append(results, result)
		}
	}
	return ScanFolderResult{Folders: len(folders), Results: results}, nil
}

// handleScanFolder walks a host directory; only core's nightly job may ask.
func (h *handler) handleScanFolder(w http.ResponseWriter, r *http.Request) {
	userID := SystemOwner

	var req ScanFolderRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	if len(req.Folders) == 0 {
		writeErr(w, r, http.StatusBadRequest, "folders are required")
		return
	}

	work := func(ctx context.Context) (ScanFolderResult, error) {
		return h.doScanFolder(ctx, userID, req.Folders)
	}

	if client.RunAsync(h.app.client, w, r, work) {
		return
	}

	result, err := work(r.Context())
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "%v", err)
		return
	}
	writeJSON(w, r, http.StatusOK, result)
}

func (h *handler) handleHistory(w http.ResponseWriter, r *http.Request) {
	limit := intParam(r, "limit", 50)
	offset := intParam(r, "offset", 0)

	results, err := h.app.Store.ListHistory(r.Context(), scanOwners(r), limit, offset)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "%v", err)
		return
	}
	if results == nil {
		results = make([]*ScanResult, 0)
	}
	writeJSON(w, r, http.StatusOK, results)
}

func (h *handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	status := ClamdStatus{
		SocketPath: h.app.socketPath,
		Installed:  IsClamAVInstalled(),
	}

	if pong, err := h.app.Scanner.Ping(); err == nil {
		status.Running = true
		_ = pong
	}

	if ver, err := h.app.Scanner.Version(); err == nil {
		status.Version = ver
	}

	total, threats, clean, err := h.app.Store.GetStats(r.Context(), scanOwners(r))
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "read scan stats: %v", err)
		return
	}
	status.TotalScans = total
	status.ThreatsFound = threats
	status.CleanFiles = clean

	writeJSON(w, r, http.StatusOK, status)
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, v interface{}) {
	httputil.WriteResponse(w, r, status, v)
}

func writeErr(w http.ResponseWriter, r *http.Request, status int, format string, args ...interface{}) {
	httputil.WriteError(w, r, status, format, args...)
}

func intParam(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

package antivirus

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// standInClamd answers zCONTSCAN on a unix socket as clamd does: each reply
// line ended by a NUL, the lines for a folder as answers gives them.
func standInClamd(t *testing.T, answers map[string][]string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "clamd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			cmd, _ := bufio.NewReader(conn).ReadString(0)
			folder := strings.TrimSuffix(strings.TrimPrefix(cmd, "zCONTSCAN "), "\x00")
			for _, line := range answers[folder] {
				conn.Write([]byte(line + "\x00"))
			}
			conn.Close()
		}
	}()
	return sock
}

func scanFolders(t *testing.T, sock string, folders ...string) *httptest.ResponseRecorder {
	t.Helper()
	app, mux := newTestApp(t)
	app.Scanner = NewScanner(sock)
	body, _ := json.Marshal(ScanFolderRequest{Folders: folders})
	req := httptest.NewRequest("POST", "/api/scan-folder", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// The nightly scan asks clamd, which runs on the Mac, to scan each folder
// holding people's files: the app's container holds no host files. What
// clamd finds is recorded; a folder clean is nothing to record. Walked in
// the container before, the folder was not there, and every night the scan
// found nothing and said so.
func TestScanFolder_ClamdScansEachFolder(t *testing.T) {
	sock := standInClamd(t, map[string][]string{
		"/data/blobs": {"/data/blobs: OK"},
		"/data/users": {"/data/users/alice/x.exe: Eicar-Test-Signature FOUND", "/data/users/bob/y.doc: Win.Trojan FOUND"},
	})
	rec := scanFolders(t, sock, "/data/blobs", "/data/users")
	if rec.Code != http.StatusOK {
		t.Fatalf("the nightly scan: %d %s", rec.Code, rec.Body)
	}
	var result ScanFolderResult
	strictDecode(t, rec.Body.Bytes(), &result)
	if result.Folders != 2 || len(result.Results) != 2 {
		t.Fatalf("the nightly scan found %+v, want 2 folders and the 2 threats", result)
	}
	for i, want := range []string{"Eicar-Test-Signature", "Win.Trojan"} {
		if r := result.Results[i]; r.Verdict != "infected" || r.ThreatName != want {
			t.Errorf("result %d = %+v, want infected with %s", i, r, want)
		}
	}
}

// A folder clamd cannot read fails the scan, naming the folder and clamd's
// reason, as does clamd not answering: never a night that scanned nothing.
func TestScanFolder_AFolderClamdCannotReadFailsTheScan(t *testing.T) {
	sock := standInClamd(t, map[string][]string{
		"/data/gone": {"/data/gone: lstat() failed: No such file or directory. ERROR"},
	})
	if rec := scanFolders(t, sock, "/data/gone"); rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "No such file") {
		t.Fatalf("a folder clamd cannot read: %d %s, want 500 with clamd's reason", rec.Code, rec.Body)
	}
	if rec := scanFolders(t, filepath.Join(t.TempDir(), "no.sock"), "/data/blobs"); rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "clamd") {
		t.Fatalf("clamd not answering: %d %s, want 500 naming clamd", rec.Code, rec.Body)
	}
	if rec := scanFolders(t, sock); rec.Code != http.StatusBadRequest {
		t.Fatalf("a scan naming no folder: %d %s, want 400", rec.Code, rec.Body)
	}
}

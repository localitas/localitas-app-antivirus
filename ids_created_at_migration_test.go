package antivirus

import (
	"slices"
	"testing"
)

const idsCreatedAtMigration = "20261215-230638-000"

// A scan recorded before the migration keeps its ID and everything else and
// was made when it was scanned; a scan recorded after is made then.
func TestIDsCreatedAtMigration_KeepsScansAndStampsThem(t *testing.T) {
	db := openCoreSQLite(t)
	migrateBetween(t, db, "", idsCreatedAtMigration)
	if _, err := db.Exec(`INSERT INTO scan_results (id, user_id, filename, file_size, verdict, threat_name, storage_path, duration_ms, scanned_at) VALUES ('scan-1', 'alice', 'a.exe', 10, 'infected', 'Eicar', '/q/a', 5, 1700000001)`); err != nil {
		t.Fatal(err)
	}
	const data = `SELECT id, user_id, filename, file_size, verdict, threat_name, storage_path, duration_ms, scanned_at FROM scan_results ORDER BY id`
	before := rowsOf(t, db, data)

	migrateBetween(t, db, idsCreatedAtMigration, "")

	if after := rowsOf(t, db, data); !slices.Equal(before, after) {
		t.Fatalf("scans changed: %v, were %v", after, before)
	}
	requireStamps(t, db, "scan_results", "id", map[string]int64{"scan-1": 1700000001})
	requireNewRowStamped(t, db, "scan_results", "id", "scan-2", `INSERT INTO scan_results (id, user_id, filename, verdict, scanned_at) VALUES ('scan-2', 'alice', 'b.txt', 'clean', 1)`)
}

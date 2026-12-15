package antivirus

import (
	"context"
	"testing"

	"github.com/oklog/ulid/v2"
)

// assertULIDsInCreationOrder fails unless every id is a ULID and the ids,
// listed in the order they were made, are strictly increasing: distinct, and
// sorting them gives creation order.
func assertULIDsInCreationOrder(t *testing.T, kind string, ids []string) {
	t.Helper()
	for i, id := range ids {
		if _, err := ulid.ParseStrict(id); err != nil {
			t.Fatalf("%s id %q is not a ULID: %v", kind, id, err)
		}
		if i > 0 && ids[i-1] >= id {
			t.Fatalf("%s ids out of creation order or repeated: %q then %q", kind, ids[i-1], id)
		}
	}
}

// Scans recorded back to back get distinct ULIDs that sort in the order the
// scans were recorded.
func TestRecordScan_IDsAreULIDsInCreationOrder(t *testing.T) {
	app, _ := newTestApp(t)
	ctx := context.Background()
	var ids []string
	for range 200 {
		scan, err := app.Store.RecordScan(ctx, "alice", "f.bin", 1, "clean", "", "/tmp/f", 1)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, scan.ID)
	}
	assertULIDsInCreationOrder(t, "scan", ids)
}

// The id a scan is stored under is the ULID RecordScan returned.
func TestRecordScan_StoresTheULIDItReturns(t *testing.T) {
	app, _ := newTestApp(t)
	ctx := context.Background()
	made, err := app.Store.RecordScan(ctx, "alice", "f.bin", 1, "clean", "", "/tmp/f", 1)
	if err != nil {
		t.Fatal(err)
	}
	history, err := app.Store.ListHistory(ctx, []string{"alice"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].ID != made.ID {
		t.Fatalf("history %+v, want the one scan %s", history, made.ID)
	}
	assertULIDsInCreationOrder(t, "scan", []string{history[0].ID})
}

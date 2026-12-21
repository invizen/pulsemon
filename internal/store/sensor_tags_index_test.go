package store

import "testing"

func TestSensorTagsTagIndexBootReplay(t *testing.T) {
	st := openTestStore(t)
	if !indexExists(t, st, "idx_sensor_tags_tag") {
		t.Fatal("idx_sensor_tags_tag missing after fresh schema initialization")
	}
	var column string
	if err := st.QueryRow(`SELECT name FROM pragma_index_info('idx_sensor_tags_tag')`).Scan(&column); err != nil {
		t.Fatalf("read idx_sensor_tags_tag columns: %v", err)
	}
	if column != "tag" {
		t.Fatalf("idx_sensor_tags_tag first column = %q, want tag", column)
	}

	// The index belongs to the every-boot DDL, not a new migration slot.
	if _, err := st.Exec(`DROP INDEX idx_sensor_tags_tag`); err != nil {
		t.Fatalf("drop index for replay probe: %v", err)
	}
	if err := st.InitSchema(); err != nil {
		t.Fatalf("re-run InitSchema: %v", err)
	}
	if !indexExists(t, st, "idx_sensor_tags_tag") {
		t.Fatal("boot DDL did not restore idx_sensor_tags_tag on an existing DB")
	}
}

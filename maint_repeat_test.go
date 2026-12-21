package main

import (
	"testing"
	"time"

	"pulsemon/internal/store"
)

func TestActiveOccurrenceRejectsUnknownRepeat(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.Local)
	unknown := store.MaintWindow{Repeat: "monthly", StartMin: 0, DurMin: 1440}
	if _, ok := activeOccurrence(unknown, now); ok {
		t.Fatal("unknown repeat matched as a daily window")
	}

	daily := unknown
	daily.Repeat = "daily"
	if _, ok := activeOccurrence(daily, now); !ok {
		t.Fatal("daily control window did not match")
	}
	weekly := unknown
	weekly.Repeat = "weekly"
	weekly.Days = []int{int(now.Weekday())}
	if _, ok := activeOccurrence(weekly, now); !ok {
		t.Fatal("weekly control window did not match")
	}
}

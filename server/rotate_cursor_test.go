package server

import "testing"

func TestRotateCursorPersistence(t *testing.T) {
	saved := 0
	task := &Task{
		LLMRotate:     true,
		LLMProfileIDs: []int64{10, 20, 30},
		rotatePersist: func(next int) { saved = next },
	}

	p1, ok := task.nextRotatedProfile()
	if !ok || p1 != 10 || saved != 1 {
		t.Fatalf("first pick = (%d, %v, saved=%d), want (10, true, 1)", p1, ok, saved)
	}
	p2, ok := task.nextRotatedProfile()
	if !ok || p2 != 20 || saved != 2 {
		t.Fatalf("second pick = (%d, %v, saved=%d), want (20, true, 2)", p2, ok, saved)
	}

	// Simulate restart: new Task hydrated with saved cursor.
	restarted := &Task{
		LLMRotate:     true,
		LLMProfileIDs: []int64{10, 20, 30},
		rotateNext:    saved,
	}
	p3, ok := restarted.nextRotatedProfile()
	if !ok || p3 != 30 {
		t.Fatalf("post-restart pick = (%d, %v), want (30, true)", p3, ok)
	}
}

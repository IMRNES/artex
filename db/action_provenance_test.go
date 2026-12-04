package db

import "testing"

func TestProvenanceIndex(t *testing.T) {
	idx := NewProvenanceIndex()
	idx.Link(ActionDestinationLink{
		ActionID:    "act-1",
		TaskID:      42,
		ToolName:    "curl",
		Destination: "api.example.com:443",
		Source:      "mitm",
		Known:       true,
	})
	idx.Link(ActionDestinationLink{
		ActionID:    "act-2",
		TaskID:      42,
		ToolName:    "bash",
		Destination: "169.254.169.254:80",
		Known:       false,
	})

	acts := idx.DestinationsForAction("act-1")
	if len(acts) != 1 || acts[0].Destination != "api.example.com:443" || !acts[0].Known {
		t.Fatalf("unexpected act-1 links: %+v", acts)
	}

	unknown := idx.DestinationsForAction("act-2")
	if len(unknown) != 1 || unknown[0].Known || unknown[0].Source != "unknown" {
		t.Fatalf("expected unknown attribution preserved, got %+v", unknown)
	}

	byDest := idx.ActionsForDestination("api.example.com:443")
	if len(byDest) != 1 || byDest[0].ActionID != "act-1" {
		t.Fatalf("unexpected destination lookup: %+v", byDest)
	}
}

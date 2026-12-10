package intel

import (
	"errors"
	"testing"
)

// catalogEntry returns the status for one catalog entry by name.
func catalogEntry(t *testing.T, probe ProbeFunc, name string) CatalogToolStatus {
	t.Helper()
	SetToolProbe(probe)
	t.Cleanup(func() { SetToolProbe(nil) })
	for _, item := range ListToolCatalog() {
		if item.Name == name {
			return item
		}
	}
	t.Fatalf("%s is not in the catalog", name)
	return CatalogToolStatus{}
}

// TestCatalogAvailabilityComesFromTheProbe proves a bundled binary's
// availability is decided by the probe (the runner image in production), not by
// the panel process. The audit found the catalog reporting nuclei unavailable
// because the panel host had no nuclei while the worker ran it.
func TestCatalogAvailabilityComesFromTheProbe(t *testing.T) {
	var asked []string
	probe := func(names []string) ([]ToolProbeResult, error) {
		asked = names
		return []ToolProbeResult{{Name: "nuclei", Path: "/usr/local/bin/nuclei", Version: "v3.11.1"}}, nil
	}
	nuclei := catalogEntry(t, probe, "nuclei")
	if !nuclei.Available || nuclei.AvailableFrom != AvailableInWorker {
		t.Fatalf("nuclei: available=%v from=%q, want available from the worker image", nuclei.Available, nuclei.AvailableFrom)
	}
	if nuclei.ResolvedPath != "/usr/local/bin/nuclei" || nuclei.Version != "v3.11.1" {
		t.Fatalf("nuclei: path=%q version=%q, want the probe's answer", nuclei.ResolvedPath, nuclei.Version)
	}
	if len(asked) == 0 {
		t.Fatal("the probe was not consulted")
	}
	// Every bundled binary is asked about in one call: the probe is a container
	// start, so asking once is the difference between one start and twenty.
	seen := map[string]bool{}
	for _, n := range asked {
		seen[n] = true
	}
	if !seen["nuclei"] || !seen["ffuf"] || !seen["syft"] {
		t.Fatalf("probe asked %q, want every bundled binary", asked)
	}
}

// TestCatalogProbeFailureIsUnknown proves a failed probe reports unknown, not
// unavailable: the tool may well be in the image, and the panel cannot tell.
func TestCatalogProbeFailureIsUnknown(t *testing.T) {
	failing := func([]string) ([]ToolProbeResult, error) {
		return nil, errors.New("runner unreachable")
	}
	nuclei := catalogEntry(t, failing, "nuclei")
	if nuclei.Available {
		t.Fatal("a failed probe must not report the tool as available")
	}
	if !nuclei.UnknownAvailability || nuclei.AvailableFrom != Unknown {
		t.Fatalf("nuclei: unknown=%v from=%q, want unknown availability, not unavailable", nuclei.UnknownAvailability, nuclei.AvailableFrom)
	}
}

// TestCatalogNoProbeIsUnknown proves the zero configuration is unknown, not
// "every tool is missing".
func TestCatalogNoProbeIsUnknown(t *testing.T) {
	SetToolProbe(nil)
	t.Cleanup(func() { SetToolProbe(nil) })
	for _, item := range ListToolCatalog() {
		if item.Native {
			continue
		}
		if item.Available {
			t.Fatalf("%s reported available with no probe installed", item.Name)
		}
		if !item.UnknownAvailability {
			t.Fatalf("%s reported neither available nor unknown with no probe installed", item.Name)
		}
	}
}

// TestCatalogNativeToolIsBuiltin proves a native tool is available without a
// probe: it is implemented in the panel binary, so no image is involved.
func TestCatalogNativeToolIsBuiltin(t *testing.T) {
	native := catalogEntry(t, func([]string) ([]ToolProbeResult, error) {
		return nil, errors.New("probe must not be needed for a native tool")
	}, "port_scan")
	if !native.Available || native.AvailableFrom != AvailableBuiltin {
		t.Fatalf("port_scan: available=%v from=%q, want available as builtin", native.Available, native.AvailableFrom)
	}
}

// TestCatalogAbsentBinaryIsUnavailableNotUnknown proves a probe that answered
// and did not list the binary reports it unavailable — a real negative, distinct
// from a probe that could not answer.
func TestCatalogAbsentBinaryIsUnavailableNotUnknown(t *testing.T) {
	answered := func([]string) ([]ToolProbeResult, error) {
		return nil, nil
	}
	nuclei := catalogEntry(t, answered, "nuclei")
	if nuclei.Available || nuclei.UnknownAvailability {
		t.Fatalf("nuclei: available=%v unknown=%v, want a real negative answer", nuclei.Available, nuclei.UnknownAvailability)
	}
}

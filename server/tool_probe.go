package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent/intel"
	"github.com/Autumn-27/artex/sandbox"
)

// ToolProbeClient is the runner call the catalog probe needs. *sandbox.Client
// implements it; a nil client means this deployment has no runner.
type ToolProbeClient interface {
	ProbeTools(ctx context.Context, names []string) (sandbox.ToolProbeResponse, error)
}

// InstallToolProbe points the tool catalog at the place commands actually run.
//
// In ARTEX_SANDBOX=required the runner image is that place, so availability is
// read from the image and a probe that cannot run leaves it unknown — a panel
// host with no nuclei says nothing about the worker, and the audit found exactly
// that mistake (catalog reported nuclei unavailable while the worker ran it).
//
// With the sandbox off the panel host is where commands run, so the host is the
// right source there. It is still a real read (exec.LookPath), never a guess.
func InstallToolProbe(client ToolProbeClient, mode string) {
	if mode != sandbox.ModeRequired {
		intel.SetToolProbe(intel.LookPathProbe())
		return
	}
	if client == nil {
		intel.SetToolProbe(intel.NoProbe())
		return
	}
	intel.SetToolProbe(func(names []string) ([]intel.ToolProbeResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		resp, err := client.ProbeTools(ctx, names)
		if err != nil {
			return nil, err
		}
		if resp.Unknown {
			// The runner answered but could not read the image: that is still
			// unknown, not "the image carries none of these".
			log.Printf("[catalog] runner tool probe unavailable: %s", resp.Reason)
			return nil, errToolProbeUnknown{reason: resp.Reason}
		}
		out := make([]intel.ToolProbeResult, 0, len(resp.Tools))
		for _, t := range resp.Tools {
			out = append(out, intel.ToolProbeResult{Name: t.Name, Path: t.Path, Version: t.Version})
		}
		return out, nil
	})
}

// errToolProbeUnknown carries the runner's own reason when it answered but had
// no image to read.
type errToolProbeUnknown struct{ reason string }

func (e errToolProbeUnknown) Error() string {
	if e.reason == "" {
		return "runner could not read its worker image"
	}
	return "runner could not read its worker image: " + e.reason
}

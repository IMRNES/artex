package server

// notify_health.go — notification channel health checks:
//   Every 6 hours send one probe to each enabled channel (lightweight: reuses the
//   "test message" delivery), and write the result to
//   notification_channels.health_ok/health_at/health_err. When the delivery engine sees a
//   channel with health_ok=false it stops delivering (messages stay queued until recovery);
//   the channel page shows the latest check status.
//   The first round runs 90s after startup (so a dead webhook is found without waiting 6h).

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/notify"
)

const notifyHealthInterval = 6 * time.Hour

// startNotifyHealthLoop starts the health-check loop (idempotent: called once from server New).
func (s *Server) startNotifyHealthLoop() {
	ctx := s.ctx // captured once; see startKBDistillLoop
	go func() {
		time.Sleep(90 * time.Second) // wait for PG/channel config to be ready
		s.notifyHealthPass(ctx)
		t := time.NewTicker(notifyHealthInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.notifyHealthPass(ctx)
			}
		}
	}()
}

// notifyHealthPass runs one health-check round: probe every enabled channel once.
// A failed probe is only recorded and does not affect other channels; the channel page/API
// can query the latest result at any time.
func (s *Server) notifyHealthPass(ctx context.Context) {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	rows, err := pg.Query(`SELECT id, kind, config FROM notification_channels WHERE enabled`)
	if err != nil {
		return
	}
	type target struct {
		id     int64
		kind   string
		config []byte
	}
	targets := []target{}
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.id, &t.kind, &t.config); err == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()
	if len(targets) == 0 {
		return
	}
	baseURL := s.notifierBaseURL(pg)
	for _, t := range targets {
		// The probe message matches the manual test: obviously a probe, not a real finding.
		if err := s.probeChannel(ctx, t.kind, t.config, baseURL); err != nil {
			log.Printf("[notify] channel #%d(%s) health check failed: %v", t.id, t.kind, err)
			_, _ = pg.Exec(`UPDATE notification_channels SET health_ok=false, health_at=now(), health_err=$1 WHERE id=$2`,
				truncateStr(err.Error(), 300), t.id)
			continue
		}
		_, _ = pg.Exec(`UPDATE notification_channels SET health_ok=true, health_at=now(), health_err='' WHERE id=$1`, t.id)
	}
}

// probeChannel sends a probe message to a single channel.
func (s *Server) probeChannel(ctx context.Context, kind string, config []byte, baseURL string) error {
	channel, ok := notify.Get(kind)
	if !ok {
		return fmt.Errorf("channel type %q is not registered", kind)
	}
	var cfg map[string]any
	if len(config) > 0 {
		_ = json.Unmarshal(config, &cfg)
	}
	if err := channel.Validate(cfg); err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err := channel.Send(pctx, cfg, notifyTestMessage(baseURL))
	return err
}

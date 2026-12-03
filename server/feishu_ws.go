package server

// feishu_ws.go — Feishu long-connection client (SDK ws): receives card button
// callbacks from the intranet. Outbound WebSocket to open.feishu.cn, so no
// public address/domain/certificate is needed. Started only when feishu_app
// config is enabled; with empty config it never connects (zero overhead).

import (
	"context"
	"fmt"
	"log"

	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"
)

// StartFeishuWS starts the long connection. Config changes take effect on
// process restart (the config page prompts after saving).
func (s *Server) StartFeishuWS(ctx context.Context) {
	cfg := s.loadFeishuAppConfig()
	if !cfg.Enabled || cfg.AppID == "" || cfg.AppSecret == "" {
		return
	}
	feishuApp.mu.Lock()
	feishuApp.cfg = cfg
	feishuApp.mu.Unlock()

	// Card button callback: update the card in place (button area replaced by
	// the result text) + Toast notification.
	handler := dispatcher.NewEventDispatcher("", "")
	handler.OnP2CardActionTrigger(func(ctx context.Context, e *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
		if e == nil || e.Event == nil || e.Event.Action == nil {
			return nil, nil
		}
		result := s.handleFeishuCardAction(e.Event.Action.Value)
		operator := ""
		if e.Event.Operator != nil && len(e.Event.Operator.OpenID) >= 8 {
			operator = "\nOperator: `" + e.Event.Operator.OpenID[:12] + "…`"
		}
		log.Printf("[feishu-ws] card approval: %s", result)
		return &callback.CardActionTriggerResponse{
			Toast: &callback.Toast{Type: "info", Content: result},
			Card: &callback.Card{
				Type: "raw",
				Data: map[string]any{
					"config": map[string]any{"wide_screen_mode": true},
					"header": map[string]any{
						"title":    map[string]any{"tag": "plain_text", "content": "⏸ Action pending approval · Handled"},
						"template": "grey",
					},
					"elements": []any{
						map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": result + operator}},
					},
				},
			},
		}, nil
	})

	// Message receive (only to grab the open_id for one-time setup: the user
	// sends the app a message, the log prints it, then it is pasted into config)
	handler.OnP2MessageReceiveV1(func(ctx context.Context, e *larkim.P2MessageReceiveV1) error {
		if e != nil && e.Event != nil && e.Event.Sender != nil && e.Event.Sender.SenderId != nil {
			oid := e.Event.Sender.SenderId.OpenId
			log.Printf("[feishu-ws] message received, sender open_id: %s (put it into feishu_app.notify_user_ids, then restart)", deref(oid))
		}
		return nil
	})

	cli := larkws.NewClient(cfg.AppID, cfg.AppSecret,
		larkws.WithEventHandler(handler),
		larkws.WithAutoReconnect(true),
	)
	go func() {
		if err := cli.Start(ctx); err != nil {
			log.Printf("[feishu-ws] long connection exited: %v", err)
		}
	}()
	log.Printf("[feishu-ws] Feishu long connection started (app %s…, card button approval ready)", fmt.Sprintf("%.10s", cfg.AppID))
}

// deref safely dereferences a string pointer.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

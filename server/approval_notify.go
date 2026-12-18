package server

// approval_notify.go — bridges pending-approval events to the new notification center.
// interceptor.HandleAsk calls back here after creating a pending-approval record (wired in server.New),
// writing a notification_events(approval_pending) row that the Notifier fans out to every
// enabled channel within 3 seconds (the Feishu card carries a "go approve/deny" link back).
// Failures are only logged — a notification outage must never block the approval flow itself.

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/notify"
)

func (s *Server) enqueueApprovalEvent(pendingID int64, taskID, agentName, toolName, reason string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tid := int64(0)
	if n, err := strconv.ParseInt(taskID, 10, 64); err == nil {
		tid = n
	}
	exp := time.Now().Add(approvalQuickTTL).Unix()
	tok := s.approvalQuickToken(pendingID, exp)
	summary := approvalEventSummary(pendingID, taskID, agentName, toolName, reason, s.notifyPublicBaseURL(), exp, tok)
	_, err := s.m.pg.AddNotificationEvent(ctx, notify.EventApprovalPending, 0, notify.Snapshot{
		Kind:      notify.EventApprovalPending,
		TaskID:    tid,
		Name:      "Action pending approval (pending #" + strconv.FormatInt(pendingID, 10) + ")",
		VulnClass: "Approval",
		Summary:   summary,
	})
	if err != nil {
		log.Printf("[notify] failed to enqueue approval event pending=%d: %v", pendingID, err)
	}
}

// approvalEventSummary builds the approval event summary. When baseURL is
// configured it appends login-free one-click approve/deny links carrying a
// 10-minute single-use token; without baseURL it falls back to plain text
// (open the platform approvals page instead).
func approvalEventSummary(pendingID int64, taskID, agentName, toolName, reason, base string, exp int64, tok string) string {
	summary := fmt.Sprintf("Task %s / %s call to %s blocked: %.200s", taskID, agentName, toolName, reason)
	if base = trimTrailingSlash(base); base != "" {
		q := fmt.Sprintf("?pid=%d&exp=%d&t=%s&", pendingID, exp, tok)
		summary += fmt.Sprintf("\n[✅ Approve](%s/approval-quick%sd=allow) · [❌ Deny](%s/approval-quick%sd=deny)",
			base, q, base, q)
	}
	return summary
}

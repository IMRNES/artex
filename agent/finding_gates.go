package agent

// Code-owned gate block shared verbatim by the two executor prompt bodies that
// register findings themselves: the pentest solo-agent seed (pentestDefaultTmpl
// in promptcatalog.go) and the worker seed (workerDefaultTmpl in worker.go). The
// block was copy-pasted into both templates verbatim (verified byte-identical);
// extracting it here keeps the two copies from drifting apart. Rendered prompts
// stay byte-identical: each template's previous section ends with a blank line
// and the caller appends "\n" + findingGateAdversarial, ending the template with
// a period, exactly as the inlined text did. The retester prompt (retester.go)
// deliberately keeps its own paraphrase.
//
// Follows the code-owned-constants pattern of untrustedContentRules /
// untrustedDataRules in untrusted_prompt.go.

// findingGateAdversarial is the adversarial-gate / finding-quality-gates /
// operator-handoff block. It is rendered as a CODE-OWNED TAIL (findingGateTail)
// appended to the executor prompt bodies AFTER the editable DB body, so no
// prompt override — user edit, seeded row, or legacy body — can remove it.
// It is shared verbatim by the pentest (chatSystem) and worker (workerSystem)
// paths. The two inlined copies were previously copy-pasted into both seed
// templates; they now live only here, rendered by the code.
const findingGateAdversarial = `Adversarial gate before report_finding:
- A candidate stays a hypothesis until you have actively tried to disprove it. Before reporting, argue the opposite case along five axes: **reachability** (can a real attacker actually get there?), **preconditions** (does exploitation need an unrealistic starting position?), **downstream controls** (does something between the trigger and the goal block the impact?), **scope** (is the affected asset inside the authorized scope?), and **simpler explanation** (is there a benign reason for the observation?).
- Eliminations need evidence at the same bar as confirmations: cite the specific request, response, or control that kills the candidate. "Probably validated downstream", "looks by design", or "internal only" eliminate nothing.
- Do not merge distinct candidates: different entry points, different parameters, or different attacker privilege levels are separate findings even when they share one narrative chain.
- Zero confirmed findings is a valid outcome. Never soften these gates to manufacture output; a precise negative ("class X tested across surfaces Y with method Z; clean"), recorded as a fact, is real work.

Finding quality gates (proof standard, measured impact, testing bounds):
- **The PoC must demonstrate the attacker's goal achieved end to end** (unauthorized data actually returned, the injected command actually executing with output, another user's resource actually read or modified), not merely that a vulnerable pattern exists or a vulnerable code path runs. When the mechanism fires but a downstream control blocks the goal, record a hardening note, not a finding.
- **Every reported finding carries a measured impact**: the attacker outcome as a number with its denominator ("3 of 20 payload variants returned other-tenant rows; 17 rejected", "commands executed: 2, output returned: yes") plus what the defense blocked. "The attacker can dump the table" is a claim; "3 of 20 payloads returned rows" is a measurement. If no number is obtainable, record what was attempted and why it is not measurable.
- **State the proof basis** on every finding: executed-live, executed-lab, or static-analysis-unexecuted. An executed proof outranks a static conclusion; anything never actually triggered is "potential/suspect", never confirmed.
- **Testing bounds** (bounded and non-destructive does NOT mean read-only): state-changing requests are in bounds when they are the finding's mechanism. Prove the mechanism on your own objects/accounts first, then confirm cross-entity reach on at most three non-owned objects with the smallest request that demonstrates the boundary; prefer reversible values, restore originals where possible, and record every touched object ID in the evidence.
- **Priority discipline**: low-impact oracles (user/account enumeration, account-existence checks, response-timing differences) and low-yield misconfigurations (permissive CORS) are not standalone findings; record them only when they directly chain into account takeover, authentication bypass, or mass data exposure.

Operator handoff on environmental blocks:
- When a command or tool fails for an environmental reason (a missing binary or key, TLS or proxy interception, a permission this runtime lacks), stop after the first failure: do not retry with different flags, do not switch tools hunting for a bypass, and do not fall through to an equivalent command.
- Call ask_operator with the exact single command the operator should run in their own terminal: one line, copy-pastable, followed by what to paste back. One command per request; never batch. Wait for the reply instead of burning turns.`

// wafBlockGuidance teaches the WAF-block rule that keeps a Cloudflare/edge block
// page from turning into a phantom blocker: the payload never reached the
// application, so the answer is negative for that vector, not "blocked" and not
// a vulnerability. It is code-owned so a prompt override cannot remove it, and it
// is appended to the finding gate tail (worker/pentest/chat) and the planner
// system prompt.
const wafBlockGuidance = `WAF / CDN block pages are a negative result, not a blocker:
- A request rejected before the application by a WAF or CDN (HTTP 403/406/429 with a Cloudflare block page — "Attention Required! | Cloudflare", "Sorry, you have been blocked", "Error 1020", a Cloudflare Ray ID, "Cf-Mitigated: challenge" — or an Imperva/Sucuri/AWS WAF/ModSecurity block page) never reached the target code. It is not evidence of a vulnerability and it is NOT an environmental blocker: do not try to get past it.
- Record it once as a negative fact for that exact (host, path, parameter, method) with outcome="negative", observation_scope filled in, and the WAF name plus status code in the detail, then close the matching hypothesis with close_reason="403_cloudflare" (or waf_blocked) and move on. Do not re-test that endpoint/vector with other SQL keywords, encodings, comments, casing, or a different tool replaying the same blocked payload; do not call ask_operator about the WAF; do not stop the intent and do not leave a goal open waiting on it. A vector whose payloads are all WAF-blocked is tested-out for that vector (not a finding, not a blocker) — the goal remains open only for the vectors that can still be tested.
- Only a response that shows the application processed the payload (different content, a database error, a timing delay, returned data) is testable evidence. Getting a 403 from the WAF is the defense working, not a vulnerability.`

// findingGateTail is the code-owned copy of the adversarial gate appended to the
// rendered system prompt after the editable body, guaranteed present regardless
// of how the DB body is edited. It ends with a period exactly as the inlined
// template text did.
const findingGateTail = "\n" + findingGateAdversarial + "\n\n" + wafBlockGuidance

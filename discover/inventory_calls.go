package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/garagon/aguara/internal/safefile"
)

// ObservedCalls summarizes one exporter-defined window, not a recording of
// traffic. Requests counts attempts, including retries with distinct IDs.
type ObservedCalls struct {
	Client          string       `json:"client"`
	Scope           string       `json:"scope"`
	Server          string       `json:"server"`
	AccessProfile   string       `json:"access_profile"`
	Transport       string       `json:"transport"`
	ProtocolVersion string       `json:"protocol_version,omitempty"`
	StartedAt       string       `json:"started_at"`
	EndedAt         string       `json:"ended_at"`
	Requests        int          `json:"requests"`
	Tools           []ToolCalls  `json:"tools"`
	ExcludedEvents  int          `json:"excluded_events"`
	ListChanged     bool         `json:"list_changed,omitempty"`
	CatalogWithheld bool         `json:"catalog_withheld,omitempty"`
	Issues          []string     `json:"issues,omitempty"`
	Catalog         *CallCatalog `json:"catalog,omitempty"`
}

// ToolCalls counts one outcome per request. Returned means no reported tool
// error, not proof of a side effect. Task creation is not task completion.
type ToolCalls struct {
	Name          string        `json:"name"`
	Requests      int           `json:"requests"`
	Returned      int           `json:"returned"`
	ToolErrors    int           `json:"tool_errors"`
	RPCErrors     int           `json:"rpc_errors"`
	InputRequired int           `json:"input_required"`
	TasksCreated  int           `json:"tasks_created"`
	Unanswered    int           `json:"unanswered"`
	TaskStates    *TaskStates   `json:"task_states,omitempty"`
	InputRetries  *CallOutcomes `json:"input_retries,omitempty"`
}

// CallOutcomes counts attempts by reply. A tool's InputRetries are a subset
// of its requests, not additional calls or a count of unique operations.
type CallOutcomes struct {
	Requests      int `json:"requests"`
	Returned      int `json:"returned"`
	ToolErrors    int `json:"tool_errors"`
	RPCErrors     int `json:"rpc_errors"`
	InputRequired int `json:"input_required"`
	TasksCreated  int `json:"tasks_created"`
	Unanswered    int `json:"unanswered"`
}

func (o *CallOutcomes) add(outcome string) {
	o.Requests++
	switch outcome {
	case "returned":
		o.Returned++
	case "tool_error":
		o.ToolErrors++
	case "rpc_error":
		o.RPCErrors++
	case "input_required":
		o.InputRequired++
	case "task_created":
		o.TasksCreated++
	case "":
		o.Unanswered++
	}
}

// Use the same counters for all calls and the linked subset. Keep ToolCalls'
// original fields directly addressable in Go struct literals.
type toolTotals struct {
	CallOutcomes
	retries *CallOutcomes
	states  *TaskStates
}

// CallCatalog partitions tool names relative to one supplied listing.
// Absence from either side is not an authorization decision.
type CallCatalog struct {
	CapturedAt           string       `json:"captured_at"`
	ListedAndRequested   []string     `json:"listed_and_requested"`
	ListedWithoutRequest []string     `json:"listed_without_request"`
	RequestedNotListed   []string     `json:"requested_not_listed"`
	RequestedDiff        *CatalogDiff `json:"requested_diff,omitempty"`
}

// InventoryCalls reads a minimized tools/call export and optionally a
// tools/list capture. It never reads settings, starts a client or persists
// correlation IDs. Raw JSON-RPC messages are not a valid call export.
func InventoryCalls(ctx context.Context, path, catalog string) (*InventoryReport, error) {
	return InventoryCallsWithBaseline(ctx, path, catalog, "")
}

// InventoryCallsWithBaseline also compares the current tool listing to an
// earlier one, restricted to names requested in the exported window. Only
// the current listing must fall within the window. An empty previous path
// has the same behavior as InventoryCalls.
func InventoryCallsWithBaseline(ctx context.Context, path, catalog, previous string) (*InventoryReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if previous != "" && catalog == "" {
		return nil, errors.New("an earlier tool listing requires a current listing")
	}
	data, err := safefile.ReadRegular(path, false, MaxMCPCaptureBytes)
	if err != nil {
		return nil, errors.New("cannot read call export: expected a regular file up to 2 MiB")
	}
	w, err := parseCallWindow(ctx, data)
	if err != nil {
		return nil, err
	}
	if catalog != "" {
		reads := captureReadOptions{compare: previous != ""}
		c, err := readCapture(ctx, catalog, reads)
		if err != nil {
			return nil, fmt.Errorf("tool catalog: %w", err)
		}
		var old *capture
		if previous != "" {
			old, err = readCapture(ctx, previous, reads)
			if err != nil {
				return nil, fmt.Errorf("earlier tool catalog: %w", err)
			}
		}
		w.compare(c, old)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &InventoryReport{Scope: "calls", Partial: len(w.Issues) > 0, Sources: []InventorySource{}, Observed: &w.ObservedCalls}, nil
}

type callWindowReader struct {
	ObservedCalls
	start, latestListing time.Time
}

func parseCallWindow(ctx context.Context, data []byte) (*callWindowReader, error) {
	root, err := captureObject(ctx, data)
	if err != nil {
		return nil, err
	}
	return readCallWindow(ctx, root)
}

func (w *callWindowReader) issue(code string) {
	if !slices.Contains(w.Issues, code) {
		w.Issues = append(w.Issues, code)
	}
}

// time.Parse alone accepts out-of-range zone offsets and silently truncates
// fractions past nanoseconds, which can put a listing on the wrong side of a call.
var callTimestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func callInstant(value any) (time.Time, bool) {
	s, ok := value.(string)
	if !ok || !callTimestamp.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil && t.UTC().Year() >= 0 && t.UTC().Year() <= 9999
}

func readCallWindow(ctx context.Context, root object) (*callWindowReader, error) {
	w := &callWindowReader{}
	w.Client, _ = root["client"].(string)
	w.Scope, _ = root["scope"].(string)
	w.Server, _ = root["server"].(string)
	w.AccessProfile, _ = root["access_profile"].(string)
	w.Transport, _ = root["transport"].(string)
	start, startOK := callInstant(root["started_at"])
	end, endOK := callInstant(root["ended_at"])
	complete, known := root["complete"].(bool)
	events, ok := root["events"].([]any)
	// All fields except protocol_version are required. Reject additional
	// fields rather than silently accepting an export with private payloads.
	fields := 10
	if version, present := root["protocol_version"]; present {
		if version != currentMCP {
			return nil, errors.New("unsupported call export protocol version")
		}
		w.ProtocolVersion = currentMCP
		fields++
	}
	if root["version"] != json.Number("1") || len(root) != fields || !known || !ok || len(events) > 4096 ||
		!safeLabel(w.Client) || !safeLabel(w.Server) || !safeLabel(w.Scope) || !safeLabel(w.AccessProfile) ||
		(w.Transport != "stdio" && w.Transport != "streamable-http") {
		return nil, errors.New("expected a version 1 call export with non-secret labels, transport, complete and up to 4096 events")
	}
	if !startOK || !endOK || end.Before(start) {
		return nil, errors.New("invalid call export window")
	}
	w.StartedAt, w.EndedAt = start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano)
	w.start, w.latestListing = start, end
	if !complete {
		w.issue("incomplete_window")
	}
	if err := w.correlate(ctx, events, end); err != nil {
		return nil, err
	}
	return w, nil
}

// Request and response directions are fixed by the export format. Connections
// are local ordinals, not session tokens. Preserve numeric vs string RPC IDs.
type callKey struct {
	connection int64
	id         any
}

func callInteger(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	const maxID = 1<<53 - 1
	return i, err == nil && i >= -maxID && i <= maxID
}

func eventKey(e object, field string) (callKey, bool) {
	conn, ok := callInteger(e["connection"])
	if !ok || conn < 1 {
		return callKey{}, false
	}
	if s, ok := e[field].(string); ok {
		return callKey{conn, s}, safeLabel(s)
	}
	id, ok := callInteger(e[field])
	return callKey{conn, id}, ok
}

type callPair struct {
	tool, outcome string
	events        int
	task          taskHistory
	retryOf       callKey
}

func (w *callWindowReader) correlate(ctx context.Context, events []any, end time.Time) error {
	pairs := make(map[callKey]callPair)
	last := w.start
	for i, raw := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, _ := raw.(object)
		at, ok := callInstant(e["at"])
		if !ok || at.Before(last) || at.After(end) {
			return fmt.Errorf("invalid time or order at call event %d", i+1)
		}
		last = at
		if e["type"] == "notifications/tools/list_changed" && len(e) == 2 {
			w.ListChanged = true
			continue
		}
		key, valid := eventKey(e, "id")
		isTask := e["type"] == "task_status"
		_, retry := e["retry_of"]
		fields := 5
		if retry {
			if e["type"] != "tools/call" || w.ProtocolVersion != currentMCP {
				return fmt.Errorf("invalid input retry at call event %d", i+1)
			}
			fields++
		}
		if !valid || (!isTask && len(e) != fields) {
			return fmt.Errorf("invalid call event %d: expected minimized metadata only", i+1)
		}
		p := pairs[key]
		if isTask {
			state, ok := readTaskState(e)
			if w.ProtocolVersion != currentMCP || !ok {
				return fmt.Errorf("invalid task status at call event %d", i+1)
			}
			// The exporter identifies the original request, not a polling RPC.
			// Never attach an earlier status to a future creation.
			if p.tool == "" || p.outcome != "task_created" {
				w.issue("unmatched_task_status")
				w.ExcludedEvents++
				continue
			}
			if !p.task.observe(state) {
				w.issue("conflicting_task_status")
			}
			pairs[key] = p
			continue
		}
		p.events++
		switch e["type"] {
		case "tools/call":
			tool, _ := e["tool"].(string)
			if !safeLabel(tool) {
				return fmt.Errorf("invalid tool name at call event %d", i+1)
			}
			if retry {
				parent, ok := eventKey(e, "retry_of")
				if !ok {
					return fmt.Errorf("invalid input retry ID at call event %d", i+1)
				}
				// A later reply cannot explain an already-sent request.
				previous := pairs[parent]
				if parent == key || previous.tool != tool || previous.outcome != "input_required" {
					w.issue("unmatched_input_retry")
				} else {
					p.retryOf = parent
				}
			}
			if at.Before(w.latestListing) {
				w.latestListing = at
			}
			if p.events == 1 {
				p.tool = tool
			} else {
				w.issue("ambiguous_id")
				p.tool = ""
			}
		case "response":
			outcome, _ := e["outcome"].(string)
			switch outcome {
			case "returned", "tool_error", "rpc_error", "input_required", "task_created":
			default:
				return fmt.Errorf("invalid outcome at call event %d", i+1)
			}
			if p.events == 1 {
				w.issue("orphan_response")
			} else if p.events != 2 || p.tool == "" {
				w.issue("ambiguous_id")
				p.tool = ""
			}
			p.outcome = outcome
		default:
			return fmt.Errorf("unsupported call event %d", i+1)
		}
		pairs[key] = p
	}
	w.summarizeCalls(pairs)
	return nil
}

// A late duplicate can invalidate a pair or its link to an earlier reply.
// Aggregate only after all IDs in this window have been checked.
func (w *callWindowReader) summarizeCalls(pairs map[callKey]callPair) {
	totals := make(map[string]toolTotals)
	for _, p := range pairs {
		if p.tool == "" {
			w.ExcludedEvents += p.events + p.task.events
			continue
		}
		t := totals[p.tool]
		w.Requests++
		switch p.outcome {
		case "task_created":
			t.recordTask(p.task)
			if p.task.conflict {
				w.ExcludedEvents += p.task.events
			}
		case "":
			w.issue("missing_response")
		}
		t.add(p.outcome)
		if p.retryOf.connection != 0 && pairs[p.retryOf].tool != "" {
			if t.retries == nil {
				t.retries = &CallOutcomes{}
			}
			t.retries.add(p.outcome)
		}
		totals[p.tool] = t
	}
	w.Tools = make([]ToolCalls, 0, len(totals))
	for _, name := range sortedKeys(totals) {
		t := totals[name]
		w.Tools = append(w.Tools, ToolCalls{
			Name: name, Requests: t.Requests, Returned: t.Returned,
			ToolErrors: t.ToolErrors, RPCErrors: t.RPCErrors, InputRequired: t.InputRequired,
			TasksCreated: t.TasksCreated, Unanswered: t.Unanswered,
			TaskStates: t.states, InputRetries: t.retries,
		})
	}
}

func (w *callWindowReader) compare(c, old *capture) {
	if c.instructions != nil {
		w.issue("catalog_kind_mismatch")
	}
	if len(c.Issues) > 0 {
		w.issue("partial_catalog")
	}
	if w.Client != c.Client || w.Server != c.Server || w.Scope != c.Scope || w.AccessProfile != c.AccessProfile || w.Transport != c.Transport {
		w.issue("context_mismatch")
	}
	if w.ProtocolVersion != c.ProtocolVersion {
		w.issue("protocol_mismatch")
	}
	if _, exact := callInstant(c.rawTimestamp); !exact {
		w.issue("catalog_time_uncertain")
	} else if c.at.Before(w.start) || c.at.After(w.latestListing) {
		w.issue("catalog_outside_window")
	}
	if w.ListChanged {
		w.issue("list_changed")
	}
	if len(w.Issues) > 0 {
		w.CatalogWithheld = true
		return
	}
	d := &CallCatalog{CapturedAt: c.CapturedAt, ListedAndRequested: []string{}, ListedWithoutRequest: []string{}, RequestedNotListed: []string{}}
	if old != nil {
		if _, exact := callInstant(old.rawTimestamp); !exact {
			c.issue("catalog_time_uncertain")
		}
		d.RequestedDiff = c.startDiff(old)
		if d.RequestedDiff == nil {
			// Do not silently downgrade a three-file review to a two-file one.
			w.CatalogWithheld = true
			w.Issues = c.Issues
			return
		}
	}
	// The window already groups requests by exact name in sorted order.
	// Compare just those names, once each, after validating both listings.
	requested := make(map[string]bool, len(w.Tools))
	for _, t := range w.Tools {
		requested[t.Name] = true
		now, listed := c.tools[t.Name]
		if !listed {
			d.RequestedNotListed = append(d.RequestedNotListed, t.Name)
		}
		if diff := d.RequestedDiff; diff != nil {
			if listed {
				compareListed(diff, t.Name, now, old.tools, diff.toolChanges)
			} else if _, wasListed := old.tools[t.Name]; wasListed {
				diff.Removed = append(diff.Removed, t.Name)
			}
		}
	}
	for _, name := range c.Tools {
		if requested[name] {
			d.ListedAndRequested = append(d.ListedAndRequested, name)
		} else {
			d.ListedWithoutRequest = append(d.ListedWithoutRequest, name)
		}
	}
	w.Catalog = d
}

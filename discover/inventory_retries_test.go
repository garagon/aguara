package discover

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func retryRequest(conn int, id, previous, tool string) string {
	req := callRequest(conn, id, tool)
	return strings.TrimSuffix(req, "}") + `,"retry_of":` + previous + "}"
}

func TestInventoryInputRetryResults(t *testing.T) {
	// A concurrent request to the same tool is not necessarily a retry.
	const local = `"private-marker"`
	body := taskWindow(
		callRequest(1, local, "query"), callRequest(1, "2", "query"),
		callResponse(1, local, "input_required"),
		retryRequest(1, "3", local, "query"), callResponse(1, "2", "returned"),
		callResponse(1, "3", "input_required"),
		retryRequest(1, "4", "3", "query"), callResponse(1, "4", "tool_error"),
		callRequest(2, "3", "query"), callResponse(2, "3", "returned"),
	)
	listing := strings.Replace(captureJSON(modernRequest, modernResult), `"messages":`, `"transport":"stdio","messages":`, 1)
	earlier := strings.Replace(strings.Replace(listing, "10-01", "09-30", 1), `"query"`, `"other"`, 1)
	o := requestedCatalog(t, body, listing, earlier)
	require.Equal(t, 5, o.Requests)
	require.Zero(t, o.ExcludedEvents)
	require.Equal(t, []string{"query"}, o.Catalog.RequestedDiff.Added)
	data, err := json.Marshal(o.Tools)
	require.NoError(t, err)
	require.JSONEq(t, `[{
		"name":"query","requests":5,"returned":2,"tool_errors":1,"rpc_errors":0,
		"input_required":2,"tasks_created":0,"unanswered":0,
		"input_retries":{"requests":2,"returned":0,"tool_errors":1,"rpc_errors":0,
			"input_required":1,"tasks_created":0,"unanswered":0}
	}]`, string(data))
	data, err = json.Marshal(o)
	require.NoError(t, err)
	for _, omitted := range []string{local, "retry_of", "connection", callTime, "requestState", "inputResponses"} {
		require.NotContains(t, string(data), omitted)
	}
}

func TestInventoryInputRetryOutcomes(t *testing.T) {
	for _, tc := range []struct{ reply, counter string }{
		{"returned", "returned"}, {"tool_error", "tool_errors"}, {"rpc_error", "rpc_errors"},
		{"input_required", "input_required"}, {"task_created", "tasks_created"}, {"", "unanswered"},
	} {
		t.Run(tc.counter, func(t *testing.T) {
			events := []string{callRequest(1, "0", "query"), callResponse(1, "0", "input_required"),
				retryRequest(1, `"0"`, "0", "query")}
			if tc.reply != "" {
				events = append(events, callResponse(1, `"0"`, tc.reply))
			}
			if tc.reply == "task_created" {
				events = append(events, taskEvent(1, `"0"`, `"status":"failed"`))
			}
			r, err := InventoryCalls(t.Context(), saveCapture(t, taskWindow(events...)), "")
			require.NoError(t, err)
			require.Equal(t, tc.reply == "", r.Partial)
			require.Equal(t, 2, r.Observed.Requests)
			tool := r.Observed.Tools[0]
			if tc.reply == "task_created" {
				require.Equal(t, &TaskStates{Failed: 1}, tool.TaskStates)
			}
			b, err := json.Marshal(tool)
			require.NoError(t, err)
			var got struct {
				Retries map[string]int `json:"input_retries"`
			}
			require.NoError(t, json.Unmarshal(b, &got))
			require.Equal(t, 1, got.Retries["requests"])
			require.Equal(t, 1, got.Retries[tc.counter])
			total := 0
			for key, count := range got.Retries {
				if key != "requests" {
					total += count
				}
			}
			require.Equal(t, 1, total)
		})
	}
}

func TestInventoryInputRetryEvidence(t *testing.T) {
	req, ask := callRequest(1, "1", "query"), callResponse(1, "1", "input_required")
	retry, reply := retryRequest(1, "2", "1", "query"), callResponse(1, "2", "returned")
	for _, tc := range []struct {
		name               string
		events             []string
		issue              string
		requests, excluded int
	}{
		{"same name alone", []string{req, ask, callRequest(1, "2", "query"), reply}, "", 2, 0},
		{"missing parent", []string{retry, reply}, "unmatched_input_retry", 1, 0},
		{"wrong connection", []string{req, ask, retryRequest(2, "2", "1", "query"), callResponse(2, "2", "returned")}, "unmatched_input_retry", 2, 0},
		{"wrong ID type", []string{req, ask, retryRequest(1, "2", `"1"`, "query"), reply}, "unmatched_input_retry", 2, 0},
		{"wrong tool", []string{req, ask, retryRequest(1, "2", "1", "Query"), reply}, "unmatched_input_retry", 2, 0},
		{"self reference", []string{retryRequest(1, "2", "2", "query"), reply}, "unmatched_input_retry", 1, 0},
		{"before request", []string{retry, reply, req, ask}, "unmatched_input_retry", 2, 0},
		{"before response", []string{req, retry, ask, reply}, "unmatched_input_retry", 2, 0},
		{"after error", []string{req, callResponse(1, "1", "rpc_error"), retry, reply}, "unmatched_input_retry", 2, 0},
		{"task awaiting input", []string{req, callResponse(1, "1", "task_created"), taskEvent(1, "1", `"status":"input_required"`), retry, reply}, "unmatched_input_retry", 2, 0},
		{"parent reused late", []string{req, ask, retry, reply, req}, "ambiguous_id", 1, 3},
		{"parent reply duplicated", []string{req, ask, retry, reply, ask}, "ambiguous_id", 1, 3},
		{"retry reused late", []string{req, ask, retry, reply, retry}, "ambiguous_id", 1, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := InventoryCalls(t.Context(), saveCapture(t, taskWindow(tc.events...)), "")
			require.NoError(t, err)
			o := r.Observed
			require.Equal(t, tc.requests, o.Requests)
			require.Equal(t, tc.excluded, o.ExcludedEvents)
			require.Equal(t, tc.issue != "", r.Partial)
			if tc.issue != "" {
				require.Contains(t, o.Issues, tc.issue)
			}
			b, err := json.Marshal(o)
			require.NoError(t, err)
			require.NotContains(t, string(b), "input_retries")
		})
	}
}

func TestInventoryInputRetryInterleaved(t *testing.T) {
	// The connection, ID type and tool all matter, even when every event
	// has the same timestamp. Only the first connection's integer ID asked
	// for input. Neither the other responses nor a missing link count.
	body := taskWindow(
		callRequest(1, "1", "query"), callRequest(2, "1", "query"), callRequest(1, `"1"`, "query"),
		callResponse(2, "1", "returned"), callResponse(1, "1", "input_required"), callResponse(1, `"1"`, "tool_error"),
		retryRequest(2, "2", "1", "query"), retryRequest(1, "2", "1", "query"),
		retryRequest(1, "3", `"1"`, "query"), callRequest(1, "4", "query"),
		callResponse(1, "3", "rpc_error"), callResponse(1, "4", "returned"),
		callResponse(1, "2", "task_created"), callResponse(2, "2", "returned"),
		taskEvent(1, "2", `"status":"completed","is_error":false`),
	)
	r, err := InventoryCalls(t.Context(), saveCapture(t, body), "")
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Equal(t, []string{"unmatched_input_retry"}, r.Observed.Issues)
	require.Zero(t, r.Observed.ExcludedEvents)
	require.Equal(t, []ToolCalls{{
		Name: "query", Requests: 7, Returned: 3, ToolErrors: 1, RPCErrors: 1, InputRequired: 1, TasksCreated: 1,
		InputRetries: &CallOutcomes{Requests: 1, TasksCreated: 1},
		TaskStates:   &TaskStates{Completed: 1},
	}}, r.Observed.Tools)
}

func TestInventoryInputRetryIndependentLinks(t *testing.T) {
	// Both attempts explicitly reference the same request. Count the attempts,
	// not unique operations. A late duplicate invalidates only its own link.
	first := []string{
		callRequest(1, "1", "query"), callResponse(1, "1", "input_required"),
		retryRequest(1, "2", "1", "query"), retryRequest(1, "3", "1", "query"),
		callResponse(1, "3", "rpc_error"), callResponse(1, "2", "returned"),
	}
	for _, tc := range []struct {
		name, duplicate             string
		requests, retries, returned int
	}{
		{"two attempts", "", 3, 2, 1},
		{"duplicate child", callResponse(1, "2", "returned"), 2, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := first
			if tc.duplicate != "" {
				events = append(events, tc.duplicate)
			}
			r, err := InventoryCalls(t.Context(), saveCapture(t, taskWindow(events...)), "")
			require.NoError(t, err)
			require.Equal(t, tc.duplicate != "", r.Partial)
			require.Equal(t, tc.requests, r.Observed.Requests)
			b, err := json.Marshal(r.Observed.Tools[0])
			require.NoError(t, err)
			var tool map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(b, &tool))
			require.JSONEq(t, fmt.Sprintf(`{"requests":%d,"returned":%d,"tool_errors":0,"rpc_errors":1,
				"input_required":0,"tasks_created":0,"unanswered":0}`, tc.retries, tc.returned), string(tool["input_retries"]))
		})
	}
}

func TestInventoryInputRetryRejectsPayloads(t *testing.T) {
	req := retryRequest(1, "2", "1", "query")
	for name, raw := range map[string]string{
		"legacy":        callWindow(req),
		"wrong event":   taskWindow(strings.Replace(callResponse(1, "2", "returned"), `"outcome"`, `"retry_of":1,"outcome"`, 1)),
		"task status":   taskWindow(taskEvent(1, "2", `"status":"working","retry_of":1`)),
		"duplicate":     taskWindow(strings.Replace(req, `"retry_of"`, `"retry_of":1,"retry_of"`, 1)),
		"missing tool":  taskWindow(strings.Replace(req, `"tool":"query"`, `"inputResponses":"private-marker"`, 1)),
		"payload":       taskWindow(strings.Replace(req, `"retry_of"`, `"requestState":"private-marker","retry_of"`, 1)),
		"unknown field": taskWindow(strings.Replace(req, "retry_of", "retryOf", 1)),
	} {
		t.Run(name, func(t *testing.T) {
			r, err := InventoryCalls(t.Context(), saveCapture(t, raw), "")
			require.Error(t, err)
			require.Nil(t, r)
			require.NotContains(t, err.Error(), "private-marker")
		})
	}
	for i, invalid := range []string{`""`, `null`, `true`, `{}`, `["private-marker"]`, `1.5`, `9007199254740992`, `"private-marker/x"`} {
		t.Run(fmt.Sprintf("invalid ID %d", i), func(t *testing.T) {
			raw := taskWindow(retryRequest(1, "2", invalid, "query"))
			r, err := InventoryCalls(t.Context(), saveCapture(t, raw), "")
			require.Error(t, err)
			require.Nil(t, r)
			require.NotContains(t, err.Error(), "private-marker")
		})
	}
}

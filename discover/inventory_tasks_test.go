package discover

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func taskWindow(events ...string) string {
	return strings.Replace(callWindow(events...), `"version":1`, `"version":1,"protocol_version":"2026-07-28"`, 1)
}

func taskEvent(conn int, id, fields string) string {
	return fmt.Sprintf(`{"type":"task_status","at":%q,"connection":%d,"id":%s,%s}`, callTime, conn, id, fields)
}

func TestInventoryTaskStates(t *testing.T) {
	// Interleave two connections and both JSON ID types. Only the latest
	// observation for each original tools/call belongs in its tool's totals.
	const private = `"private-marker"`
	body := taskWindow(
		callRequest(1, "1", "query"), callRequest(2, "1", "query"), callRequest(1, `"1"`, "publish"),
		callResponse(2, "1", "task_created"), callResponse(1, `"1"`, "task_created"), callResponse(1, "1", "task_created"),
		taskEvent(1, "1", `"status":"working"`), taskEvent(1, `"1"`, `"status":"input_required"`),
		taskEvent(2, "1", `"status":"failed"`), taskEvent(1, "1", `"status":"input_required"`),
		taskEvent(1, "1", `"status":"working"`), taskEvent(1, "1", `"status":"completed","is_error":true`),
		taskEvent(1, "1", `"status":"completed","is_error":true`),
		callRequest(1, private, "query"), callResponse(1, private, "task_created"),
		callRequest(1, "2", "query"), callResponse(1, "2", "returned"),
	)
	listing := strings.Replace(captureJSON(modernRequest, modernResult), `"messages":`, `"transport":"stdio","messages":`, 1)
	r, err := InventoryCalls(t.Context(), saveCapture(t, body), saveCapture(t, listing))
	require.NoError(t, err)
	require.False(t, r.Partial)
	o := r.Observed
	require.Equal(t, 5, o.Requests)
	require.Zero(t, o.ExcludedEvents)
	require.NotNil(t, o.Catalog)
	require.Equal(t, []string{"query"}, o.Catalog.ListedAndRequested)
	require.Equal(t, []string{"publish"}, o.Catalog.RequestedNotListed)
	data, err := json.Marshal(o.Tools)
	require.NoError(t, err)
	require.JSONEq(t, `[
		{"name":"publish","requests":1,"returned":0,"tool_errors":0,"rpc_errors":0,"input_required":0,"tasks_created":1,"unanswered":0,
		 "task_states":{"working":0,"input_required":1,"completed":0,"completed_with_error":0,"failed":0,"cancelled":0,"unobserved":0}},
		{"name":"query","requests":4,"returned":1,"tool_errors":0,"rpc_errors":0,"input_required":0,"tasks_created":3,"unanswered":0,
		 "task_states":{"working":0,"input_required":0,"completed":0,"completed_with_error":1,"failed":1,"cancelled":0,"unobserved":1}}
	]`, string(data))
	data, err = json.Marshal(r)
	require.NoError(t, err)
	for _, forbidden := range []string{private, `"connection"`, `"id"`, `"events"`, callTime, `"is_error"`} {
		require.NotContains(t, string(data), forbidden)
	}
}

func TestInventoryTaskTransitions(t *testing.T) {
	states := []struct {
		name, fields string
		terminal     bool
	}{
		{"working", `"status":"working"`, false},
		{"input_required", `"status":"input_required"`, false},
		{"completed", `"status":"completed","is_error":false`, true},
		{"completed_with_error", `"status":"completed","is_error":true`, true},
		{"cancelled", `"status":"cancelled"`, true},
		{"failed", `"status":"failed"`, true},
	}
	for _, from := range states {
		for _, to := range states {
			t.Run(from.name+"/"+to.name, func(t *testing.T) {
				body := taskWindow(callRequest(1, "7", "query"), callResponse(1, "7", "task_created"),
					taskEvent(1, "7", from.fields), taskEvent(1, "7", to.fields), taskEvent(1, "7", to.fields))
				r, err := InventoryCalls(t.Context(), saveCapture(t, body), "")
				require.NoError(t, err)
				o := r.Observed
				require.Equal(t, 1, o.Requests)
				require.Equal(t, 1, o.Tools[0].TasksCreated)
				raw, err := json.Marshal(o.Tools[0])
				require.NoError(t, err)
				var result struct {
					States map[string]int `json:"task_states"`
				}
				require.NoError(t, json.Unmarshal(raw, &result))
				expected := to.name
				if from.terminal && from.name != to.name {
					require.True(t, r.Partial)
					require.Equal(t, []string{"conflicting_task_status"}, o.Issues)
					require.Equal(t, 3, o.ExcludedEvents)
					expected = "unobserved"
				} else {
					require.False(t, r.Partial)
					require.Zero(t, o.ExcludedEvents)
				}
				require.Equal(t, 1, result.States[expected])
				total := 0
				for _, count := range result.States {
					total += count
				}
				require.Equal(t, 1, total)
			})
		}
	}
}

func TestInventoryTaskAmbiguousEvidence(t *testing.T) {
	req, created := callRequest(1, "1", "publish"), callResponse(1, "1", "task_created")
	working := taskEvent(1, "1", `"status":"working"`)
	for _, tc := range []struct {
		name     string
		events   []string
		issue    string
		excluded int
		want     ToolCalls
	}{
		{"before request", []string{working, req, created}, "unmatched_task_status", 1, ToolCalls{Name: "publish", Requests: 1, TasksCreated: 1}},
		{"before reply", []string{req, working, created}, "unmatched_task_status", 1, ToolCalls{Name: "publish", Requests: 1, TasksCreated: 1}},
		{"synchronous", []string{req, callResponse(1, "1", "returned"), working}, "unmatched_task_status", 1, ToolCalls{Name: "publish", Requests: 1, Returned: 1}},
		{"wrong connection", []string{callRequest(2, "1", "publish"), callResponse(2, "1", "task_created"), working}, "unmatched_task_status", 1, ToolCalls{Name: "publish", Requests: 1, TasksCreated: 1}},
		{"wrong ID type", []string{callRequest(1, `"1"`, "publish"), callResponse(1, `"1"`, "task_created"), working}, "unmatched_task_status", 1, ToolCalls{Name: "publish", Requests: 1, TasksCreated: 1}},
		{"reused request", []string{req, created, working, req}, "ambiguous_id", 4, ToolCalls{}},
		{"second reply", []string{req, created, working, created}, "ambiguous_id", 4, ToolCalls{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := taskWindow(append(tc.events, callRequest(1, "2", "query"), callResponse(1, "2", "returned"))...)
			r, err := InventoryCalls(t.Context(), saveCapture(t, body), "")
			require.NoError(t, err)
			require.True(t, r.Partial)
			o := r.Observed
			require.Equal(t, []string{tc.issue}, o.Issues)
			require.Equal(t, tc.excluded, o.ExcludedEvents)
			tools := []ToolCalls{{Name: "query", Requests: 1, Returned: 1}}
			if tc.want.Requests > 0 {
				tools = append([]ToolCalls{tc.want}, tools...)
			}
			require.Equal(t, tools, o.Tools)
		})
	}
}

func TestInventoryTaskIndependentHistories(t *testing.T) {
	listing := strings.Replace(captureJSON(modernRequest, modernResult), `"messages":`, `"transport":"stdio","messages":`, 1)
	earlier := strings.Replace(strings.Replace(listing, "10-01", "09-30", 1), `"query"`, `"other"`, 1)
	first, second := taskEvent(1, "1", `"status":"failed"`), taskEvent(2, "1", `"status":"cancelled"`)
	events := []string{
		callRequest(1, "1", "query"), callResponse(1, "1", "task_created"),
		callRequest(2, "1", "query"), callResponse(2, "1", "task_created"),
		callRequest(3, "1", "query"), callResponse(3, "1", "task_created"),
	}
	var reference *ObservedCalls
	for _, order := range [][]string{{first, second}, {second, first}} {
		ordered := append(events, order...)
		got := requestedCatalog(t, taskWindow(ordered...), listing, earlier)
		require.Equal(t, []string{"query"}, got.Catalog.RequestedDiff.Added)
		require.Equal(t, &TaskStates{Failed: 1, Cancelled: 1, Unobserved: 1}, got.Tools[0].TaskStates)
		if reference != nil {
			require.Equal(t, reference, got)
		}
		reference = got

		// A conflict on the first task cannot erase the other two creations.
		conflict := taskWindow(append(ordered, taskEvent(1, "1", `"status":"working"`))...)
		r, err := InventoryCallsWithBaseline(t.Context(), saveCapture(t, conflict), saveCapture(t, listing), saveCapture(t, earlier))
		require.NoError(t, err)
		require.True(t, r.Partial)
		require.True(t, r.Observed.CatalogWithheld)
		require.Nil(t, r.Observed.Catalog)
		require.Equal(t, 2, r.Observed.ExcludedEvents)
		require.Equal(t, []ToolCalls{{
			Name: "query", Requests: 3, TasksCreated: 3, TaskStates: &TaskStates{Cancelled: 1, Unobserved: 2},
		}}, r.Observed.Tools)
	}
}

func TestInventoryTaskRejectsInvalidMetadata(t *testing.T) {
	req, created := callRequest(1, "1", "publish"), callResponse(1, "1", "task_created")
	working := taskEvent(1, "1", `"status":"working"`)
	for name, body := range map[string]string{
		"no protocol":    callWindow(req, created, working),
		"earlier":        taskWindow(req, created, strings.Replace(working, callTime, callStart, 1)),
		"no result flag": taskWindow(req, created, taskEvent(1, "1", `"status":"completed"`)),
		"null flag":      taskWindow(req, created, taskEvent(1, "1", `"status":"completed","is_error":null`)),
		"string flag":    taskWindow(req, created, taskEvent(1, "1", `"status":"completed","is_error":"false"`)),
		"wrong state":    taskWindow(req, created, taskEvent(1, "1", `"status":"failed","is_error":true`)),
		"cancel request": taskWindow(req, created, taskEvent(1, "1", `"status":"cancel_requested"`)),
		"untrusted":      taskWindow(req, created, taskEvent(1, "1", `"status":["private-marker"]`)),
		"task handle":    taskWindow(req, created, taskEvent(1, "1", `"status":"working","taskId":"private-marker"`)),
		"result":         taskWindow(req, created, taskEvent(1, "1", `"status":"completed","is_error":false,"result":"private-marker"`)),
		"swapped field":  taskWindow(req, created, taskEvent(1, "1", `"taskId":"private-marker"`)),
	} {
		t.Run(name, func(t *testing.T) {
			r, err := InventoryCalls(t.Context(), saveCapture(t, body), "")
			require.Error(t, err)
			require.Nil(t, r)
			require.NotContains(t, err.Error(), "private-marker")
		})
	}
}

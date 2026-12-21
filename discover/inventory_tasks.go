package discover

// TaskStates partitions a tool's task creations by the last observed state
// in this window. Completed excludes results reporting a tool error. Neither
// completion bucket proves that a change took effect outside the server.
type TaskStates struct {
	Working            int `json:"working"`
	InputRequired      int `json:"input_required"`
	Completed          int `json:"completed"`
	CompletedWithError int `json:"completed_with_error"`
	Failed             int `json:"failed"`
	Cancelled          int `json:"cancelled"`
	Unobserved         int `json:"unobserved"`
}

// The exporter reduces the result to one boolean. A missing result must
// never turn a bare "completed" notification into an error-free completion.
func readTaskState(e object) (string, bool) {
	state, _ := e["status"].(string)
	switch state {
	case "working", "input_required", "failed", "cancelled":
		return state, len(e) == 5
	case "completed":
		isError, ok := e["is_error"].(bool)
		if !ok || len(e) != 6 {
			return "", false
		}
		if isError {
			return "completed_with_error", true
		}
		return state, true
	default:
		return "", false
	}
}

type taskHistory struct {
	state    string
	events   int
	conflict bool
}

// A task can wait for input and resume repeatedly. Once terminal, only
// identical observations may follow. A conflict invalidates the history,
// not the original request and its task_created response.
func (h *taskHistory) observe(state string) bool {
	h.events++
	switch h.state {
	case "", "working", "input_required":
		h.state = state
	default:
		if h.state != state {
			h.conflict = true
		}
	}
	return !h.conflict
}

func (t *ToolCalls) recordTask(h taskHistory) {
	// Omit the breakdown on creation-only exports. On the first linked
	// status, account for any creations already counted without one.
	if t.TaskStates == nil && h.events > 0 {
		t.TaskStates = &TaskStates{Unobserved: t.TasksCreated}
	}
	t.TasksCreated++
	s := t.TaskStates
	if s == nil {
		return
	}
	if h.conflict || h.events == 0 {
		s.Unobserved++
		return
	}
	switch h.state {
	case "working":
		s.Working++
	case "input_required":
		s.InputRequired++
	case "completed":
		s.Completed++
	case "completed_with_error":
		s.CompletedWithError++
	case "failed":
		s.Failed++
	case "cancelled":
		s.Cancelled++
	}
}

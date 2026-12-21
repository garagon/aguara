package discover

import (
	"crypto/sha256"
	"slices"
)

// PromptMessageShape contains only validated protocol labels, never the payload.
type PromptMessageShape struct {
	Role        string `json:"role"`
	ContentType string `json:"content_type"`
}

// PromptMessageChange identifies the first differing position (one-based).
// One side is absent when its sequence ends at the common prefix.
type PromptMessageChange struct {
	BeforeCount     int                 `json:"before_count"`
	AfterCount      int                 `json:"after_count"`
	FirstDifference int                 `json:"first_difference"`
	Before          *PromptMessageShape `json:"before,omitempty"`
	After           *PromptMessageShape `json:"after,omitempty"`
}

type promptRead struct {
	client    [sha256.Size]byte
	messages  []PromptMessageShape
	ambiguous bool
	retry     bool
}

func (p *promptEntry) recordMessages(params object, shape []PromptMessageShape) bool {
	client, ok := readClientDigest(params)
	if !ok {
		return false
	}
	// A resumed exchange can depend on earlier inputs omitted from the export.
	// Never retain the opaque state or select a winner among conflicting replies.
	_, retry := params["requestState"]
	if p.messages == nil {
		p.messages = &promptRead{client: client, messages: shape, retry: retry}
	} else {
		prev := p.messages
		prev.retry = prev.retry || retry
		if prev.client != client || !slices.Equal(prev.messages, shape) {
			prev.ambiguous = true
		}
	}
	return true
}

func (d *CatalogDiff) promptMessagesChanged(name string, before, after *promptRead) bool {
	var gap string
	switch {
	case before == nil && after == nil:
		return false
	case before == nil:
		gap = "missing_before"
	case after == nil:
		gap = "missing_after"
	case before.retry || after.retry:
		gap = "request_state"
	case before.ambiguous:
		gap = "ambiguous_before"
	case after.ambiguous:
		gap = "ambiguous_after"
	case before.client != after.client:
		gap = "different_client_capabilities"
	default:
		old, now := before.messages, after.messages
		i := 0
		for i < len(old) && i < len(now) && old[i] == now[i] {
			i++
		}
		if i == len(old) && i == len(now) {
			return false
		}
		change := PromptMessageChange{BeforeCount: len(old), AfterCount: len(now), FirstDifference: i + 1}
		// Copy at most two labels so a report cannot pin the message slices.
		if i < len(old) {
			msg := old[i]
			change.Before = &msg
		}
		if i < len(now) {
			msg := now[i]
			change.After = &msg
		}
		if d.PromptMessageChanges == nil {
			d.PromptMessageChanges = make(map[string]PromptMessageChange)
		}
		d.PromptMessageChanges[name] = change
		return true
	}
	if d.PromptMessagesUncompared == nil {
		d.PromptMessagesUncompared = make(map[string]string)
	}
	d.PromptMessagesUncompared[name] = gap
	return false
}

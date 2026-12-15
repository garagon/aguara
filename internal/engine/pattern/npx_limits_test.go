package pattern

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNPXPinLimits(t *testing.T) {
	const fixed = `{"command":"npx","args":["docs@1.2.3"]}`
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Empty(t, npxJSONPins(ctx, []byte(fixed)))
	require.Empty(t, npxJSONPins(t.Context(), []byte(fixed+strings.Repeat(" ", maxNPXConfigBytes))))
	// A pin seen before the budget is exhausted must not escape a partial walk.
	many := "[" + fixed + "," + strings.Repeat("0,", maxNPXConfigValues) + "0]"
	require.Empty(t, npxJSONPins(t.Context(), []byte(many)))
	const open = `{"command":"npx","args":["docs"]}`
	content := `{"mcpServers":[` + strings.Repeat(fixed+",", 127) + open + `]}`
	pins := npxJSONPins(t.Context(), []byte(content))
	require.Len(t, pins, 127)
	require.False(t, pins[strings.LastIndex(content, `"command"`)])
}

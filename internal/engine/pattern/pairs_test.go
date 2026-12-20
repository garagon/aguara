package pattern

import (
	"regexp"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestPairIndex(t *testing.T) {
	var index PairIndex
	require.Equal(t, uintptr(128), unsafe.Sizeof(index))
	for _, tc := range []struct {
		expr, text string
		possible   bool
	}{
		{"(?i)read|fetch", "FeTcH", true},
		{"(?i)read|fetch", "nothing", false},
		{"read(?:ers)?", "read", true},
		{"parse(?:file|item)", "file", false},
		{"parse(?:file|item)", "parseitem", true},
		{"(?:xy){0,3}", "", true},
		{"(?:xy){1,3}", "abc", false},
		{"(?i)task|[ab]", "b", true},
		{"(?i)task|.", "b", true},
		{"(?i)\\brm\\s+-rf?\\s+/", "rm -r /", true},
		{"a.b", "acb", true},
		{"ab", "xaby", true},
		{"a", "x", true},
		{"(?i)exec\\(", "exech", true}, // collision, not a match
		{"(?i)exec\\(", "ex", false},
	} {
		re := regexp.MustCompile(tc.expr)
		require.True(t, index.Build(tc.text))
		var raw PairIndex
		require.True(t, raw.BuildBytes([]byte(tc.text)))
		require.Equal(t, index, raw)
		got := CompilePairFilter(re).Possible(&index)
		require.Equal(t, tc.possible, got, "%s on %q", tc.expr, tc.text)
		if re.MatchString(tc.text) {
			require.True(t, got, "discarded a real match")
		}
	}
}

func TestPairIndexFallback(t *testing.T) {
	var index PairIndex
	for _, s := range []string{"\u017fhell=true", "slac\u212a", "abc\xff", "e\u0301"} {
		require.False(t, index.Build(s))
		require.False(t, index.BuildBytes([]byte(s)))
	}
	// Even a completely saturated index must never exclude an ASCII match.
	var all strings.Builder
	for a := range 32 {
		for b := range 32 {
			all.WriteByte(byte(a))
			all.WriteByte(byte(b))
		}
	}
	require.True(t, index.Build(all.String()))
	f := CompilePairFilter(regexp.MustCompile("(?i)read|fetch"))
	require.True(t, f.Possible(&index))
	require.True(t, index.Build(""))
	require.False(t, f.Possible(&index))
	require.True(t, index.BuildBytes([]byte(all.String())))
	require.True(t, f.Possible(&index))
	require.True(t, index.BuildBytes(nil))
	require.False(t, f.Possible(&index))
}

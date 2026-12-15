package npx

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNPXPackageOperand(t *testing.T) {
	for _, tc := range []struct {
		name, argv, pkg string
	}{
		{"first argument", `["server@1.2.3","--host","x"]`, "server@1.2.3"},
		{"separator and empty data", "[\"-y\",\r\n \"--\", \"@scope/server\", \"\"]", "@scope/server"},
		{"unknown flag", `["-c","server@1.2.3"]`, ""},
		{"after separator", `["--","-y","server"]`, ""},
		{"missing package", `["--yes"]`, ""},
		{"missing array", `null`, ""},
		{"string required", `["server",null]`, ""},
		{"NUL in tail", `["server","a\u0000b"]`, ""},
		{"NUL in operand", `["tool\u0000","server"]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg, offset := JSONPackage(t.Context(), []byte(tc.argv))
			require.Equal(t, tc.pkg, pkg)
			if pkg != "" {
				require.True(t, strings.HasPrefix(tc.argv[offset:], `"`+pkg+`"`))
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	pkg, _ := JSONPackage(ctx, []byte(`["server"]`))
	require.Empty(t, pkg)
}

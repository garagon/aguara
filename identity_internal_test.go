package aguara

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToolIdentityUsesLinkedModule(t *testing.T) {
	require.Equal(t, ToolInfo{Name: "aguara", Version: "dev"}, toolIdentity(nil))
	build := &debug.BuildInfo{
		Main:     debug.Module{Path: modulePath, Version: "v1.2.3"},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "engine-commit"}},
	}
	require.Equal(t, ToolInfo{Name: "aguara", Version: "v1.2.3", Commit: "engine-commit"}, toolIdentity(build))

	for _, tc := range []struct {
		name    string
		replace *debug.Module
		version string
	}{
		{"pinned", nil, "v1.2.3"},
		{"local replacement", &debug.Module{Path: "../private-checkout"}, "dev"},
		{"versioned replacement", &debug.Module{Version: "v1.2.4"}, "v1.2.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := &debug.BuildInfo{
				Main:     debug.Module{Path: "example.org/host", Version: "v3.0.0"},
				Deps:     []*debug.Module{{Path: modulePath, Version: "v1.2.3", Replace: tc.replace}},
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "host-commit"}},
			}
			require.Equal(t, ToolInfo{Name: "aguara", Version: tc.version}, toolIdentity(build))
		})
	}
}

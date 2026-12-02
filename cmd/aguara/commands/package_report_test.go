package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The SARIF help link of package findings points at a file that exists in
// this repository, so moving or renaming the package guide fails here
// instead of leaving code scanning with a dead link.
func TestPackageDocsURIPointsAtRepositoryGuide(t *testing.T) {
	const prefix = "https://github.com/garagon/aguara/blob/main/"
	require.True(t, strings.HasPrefix(packageDocsURI, prefix))
	path, _, _ := strings.Cut(strings.TrimPrefix(packageDocsURI, prefix), "#")
	_, err := os.Stat(filepath.Join(absTestPath("../../.."), filepath.FromSlash(path)))
	require.NoError(t, err)
}

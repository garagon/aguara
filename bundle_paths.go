package aguara

import (
	"path"
	"slices"
	"strings"

	"github.com/garagon/aguara/discover"
	"github.com/garagon/aguara/internal/engine/agentpolicy"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

// BundlePathKind describes a file's role by name only. It is not a finding,
// proof of file contents or permission to read the file.
type BundlePathKind string

const (
	BundleSkill             BundlePathKind = "skill"
	BundleInstruction       BundlePathKind = "instruction"
	BundleAgentPolicy       BundlePathKind = "agent_policy"
	BundleMCPConfig         BundlePathKind = "mcp_config"
	BundlePackagePolicy     BundlePathKind = "package_policy"
	BundleProjectInventory  BundlePathKind = "project_inventory"
	BundleExcludedDirectory BundlePathKind = "excluded_directory"
	BundleExcludedExtension BundlePathKind = "excluded_extension"
	BundleOther             BundlePathKind = "other"
)

// ClassifyBundlePaths identifies candidates before a caller reads any files.
// It accepts the same relative names as ScanBundle and returns one kind per
// input, in order. An invalid set returns nil and an ErrInvalidBundle error.
// Only built-in path exclusions apply. BundleOther can include required
// helpers. Keep the original paths and apply caller policy and size limits
// independently. This function does not open files or run a scan.
func ClassifyBundlePaths(paths []string) ([]BundlePathKind, error) {
	if len(paths) == 0 || len(paths) > MaxBundleFiles {
		return nil, ErrInvalidBundle
	}
	files := make([]BundleFile, len(paths))
	for i, p := range paths {
		files[i].Path = p
	}
	if err := scanner.ValidateBundlePaths(files); err != nil {
		return nil, err
	}
	kinds := make([]BundlePathKind, len(paths))
	inventory := discover.ApprovalFiles()
	for i, p := range paths {
		kinds[i] = classifyBundlePath(p)
		// Only exact project inputs. Profile globs are not patterns here:
		// actual profile files already match the instruction classifier.
		if kinds[i] == BundleOther && slices.Contains(inventory, p) {
			kinds[i] = BundleProjectInventory
		}
	}
	return kinds, nil
}

func classifyBundlePath(p string) BundlePathKind {
	switch {
	case scanner.InSkippedDirectory(p):
		return BundleExcludedDirectory
	case scanner.HasBinaryExtension(p):
		return BundleExcludedExtension
	case strings.EqualFold(path.Base(p), "SKILL.md"):
		return BundleSkill
	case types.IsAgentInstructionFile(p):
		return BundleInstruction
	case agentpolicy.IsMCPConfigPath(p):
		return BundleMCPConfig
	case agentpolicy.IsAgentPolicyPath(p):
		return BundleAgentPolicy
	}
	switch path.Base(p) {
	case ".npmrc", "package.json", "pnpm-workspace.yaml":
		return BundlePackagePolicy
	}
	return BundleOther
}

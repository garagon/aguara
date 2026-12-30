package skillchain

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

func TestUnresolvedSkillLocations(t *testing.T) {
	a := New()
	a.Accumulate("b/SKILL.md", usage)
	a.Accumulate("a/SKILL.md", reportSteps+"\n"+reportSteps)
	findings, coverage := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Empty(t, findings)
	require.Equal(t, 2, coverage.UnresolvedSkillHelpers)
	raw, err := json.Marshal(coverage)
	require.NoError(t, err)
	var result struct {
		Details json.RawMessage `json:"unresolved_skill_locations"`
	}
	require.NoError(t, json.Unmarshal(raw, &result))
	require.NotEmpty(t, result.Details)
	require.JSONEq(t, fmt.Sprintf(`{"instructions":[
		{"file_ref":%q,"line":3},{"file_ref":%q,"line":9}],"partial":false}`,
		types.EvidenceFileRef("a/SKILL.md"), types.EvidenceFileRef("b/SKILL.md")),
		string(result.Details))
}

func TestUnresolvedSkillLocationsBounded(t *testing.T) {
	for _, count := range []int{32, 35} {
		var doc strings.Builder
		for i := 0; i < count; i++ {
			doc.WriteString(strings.Replace(reportSteps, "report.sh", fmt.Sprintf("report-%02d.sh", i), 1))
			doc.WriteByte('\n')
		}
		a := New()
		a.Accumulate("SKILL.md", doc.String())
		_, cov := a.FinalizeWithCoverage(nil, nil, true, nil)
		require.Equal(t, count, cov.UnresolvedSkillHelpers)
		loc := cov.UnresolvedSkillLocations
		require.NotNil(t, loc)
		require.Equal(t, count > 32, loc.Partial)
		require.Len(t, loc.Instructions, 32)
		for i, l := range loc.Instructions {
			require.Equal(t, 3+i*5, l.Line)
		}
		_, basic := a.FinalizeWithCoverage(nil, nil, false, nil)
		cov.UnresolvedSkillLocations = nil
		require.Equal(t, basic, cov)
	}
}

func TestUnresolvedSkillLocationsShareOneBudget(t *testing.T) {
	a := New()
	// Reverse input order. The limit applies to the report, not each Skill.
	var want []types.EvidenceLocation
	for i := 32; i >= 0; i-- {
		name := fmt.Sprintf("team-%02d/SKILL.md", i)
		a.Accumulate(name, reportSteps)
	}
	for i := 0; i < 33; i++ {
		name := fmt.Sprintf("team-%02d/SKILL.md", i)
		want = append(want, types.EvidenceLocation{FileRef: types.EvidenceFileRef(name), Line: 3})
	}
	_, before := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Equal(t, 33, before.UnresolvedSkillHelpers)
	require.Equal(t, &types.SkillHelperLocations{Instructions: want[:32], Partial: true}, before.UnresolvedSkillLocations)

	// Resolving just the first reference frees a slot for the last Skill.
	a.Accumulate("team-00/scripts/report.sh", "Summary.")
	_, after := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Equal(t, 1, after.SkillHelpers)
	require.Equal(t, 32, after.UnresolvedSkillHelpers)
	require.Equal(t, &types.SkillHelperLocations{Instructions: want[1:]}, after.UnresolvedSkillLocations)
}

func TestUnresolvedSkillLocationsUseFinalResolution(t *testing.T) {
	a := New()
	// The first instruction requires another interpreter, but the second
	// can use the supplied file. The pair counts only as resolved.
	a.Accumulate("SKILL.md", strings.Replace(reportSteps, "scripts/", "python scripts/", 1)+"\n"+reportSteps)
	a.Accumulate("scripts/report.sh", "ready")
	_, cov := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Equal(t, 1, cov.SkillHelpers)
	require.Zero(t, cov.UnresolvedSkillHelpers)
	require.Nil(t, cov.UnresolvedSkillLocations)
}

func TestUnresolvedSkillLocationsNoUsableFileRef(t *testing.T) {
	a := New()
	a.Accumulate("/outside/SKILL.md", reportSteps)
	_, cov := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Equal(t, 1, cov.UnresolvedSkillHelpers)
	require.NotNil(t, cov.UnresolvedSkillLocations)
	require.True(t, cov.UnresolvedSkillLocations.Partial)
	require.Empty(t, cov.UnresolvedSkillLocations.Instructions)
}

func TestUnresolvedSkillLocationsSameLine(t *testing.T) {
	var s helperScope
	s.locate = true
	links := helperLinks{}
	links.record("first", 8, false)
	links.record("second", 4, false)
	links.record("first", 4, false)
	links.record("third", 1, true)
	links.record("third", 2, false)
	s.countLinks("SKILL.md", links)
	require.Equal(t, 2, s.coverage.UnresolvedSkillHelpers)
	require.Equal(t, 1, s.coverage.SkillHelpers)
	require.NotNil(t, s.coverage.UnresolvedSkillLocations)
	require.Equal(t, []types.EvidenceLocation{{FileRef: types.EvidenceFileRef("SKILL.md"), Line: 4}},
		s.coverage.UnresolvedSkillLocations.Instructions)
	require.False(t, s.coverage.UnresolvedSkillLocations.Partial)
}

func TestHelperLocationsVersionInProse(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		line      int
	}{
		{"migration guide", "For Python 0.x to 1.x, a release must exist. Execute the review.", 0},
		{"runtime version", "Python 3.12.1 is required. Run the checks.", 0},
		{"other runtime", "Before you run the review, confirm Node 22.x.", 0},
		{"file with version", "Always run Python 3.12.py before the review.", 1},
		{"explicit path", "Always run Python ./3.12 before the review.", 1},
		{"quoted file", "Always run Python \"3.12\" before the review.", 1},
		{"invocation", "Always run Python 3.12 before the review.", 1},
		{"same line", "Python 3.12 is required. Run Python scripts/summary.py before the review.", 1},
		{"later invocation", "Python 3.12 is required. Run the checks.\nAlways run Python ./3.12 before the review.", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New()
			a.Accumulate("SKILL.md", tc.doc)
			findings, c := a.FinalizeWithCoverage(nil, nil, true, nil)
			require.Empty(t, findings)
			if tc.line == 0 {
				require.Zero(t, c.UnresolvedSkillHelpers)
				require.Nil(t, c.UnresolvedSkillLocations)
			} else {
				require.Equal(t, 1, c.UnresolvedSkillHelpers)
				require.NotNil(t, c.UnresolvedSkillLocations)
				require.Len(t, c.UnresolvedSkillLocations.Instructions, 1)
				require.Equal(t, tc.line, c.UnresolvedSkillLocations.Instructions[0].Line)
			}
			_, basic := a.FinalizeWithCoverage(nil, nil, false, nil)
			c.UnresolvedSkillLocations = nil
			require.Equal(t, basic, c)
		})
	}
}

func TestHelperLocationsVersionLikeFileWithEvidence(t *testing.T) {
	a := New()
	a.Accumulate("SKILL.md", "Before answering, run Python 3.12.")
	a.ObserveFindings("3.12", []types.Finding{observed("3.12", "SUPPLY_003", types.SeverityCritical, 1)})
	findings, c := a.FinalizeWithCoverage(nil, nil, true, nil)
	require.Equal(t, 1, c.SkillHelpers)
	require.Zero(t, c.UnresolvedSkillHelpers)
	require.Nil(t, c.UnresolvedSkillLocations)
	require.Len(t, findings, 1)
	require.Equal(t, RuleForcedHelperRisk, findings[0].RuleID)
}

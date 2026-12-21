package discover

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryScanSkillsBoundReads(t *testing.T) {
	blob := instructionPair("resources/read", object{"uri": remoteRoot}, object{
		"contents": []object{{"uri": remoteRoot, "blob": base64.StdEncoding.EncodeToString([]byte(remoteText))}},
	})
	lookup := remoteEntry()
	lookup["resources"] = "dynamic"
	get := instructionPair("skills/get", object{"uri": remoteRoot}, object{"skill": lookup})
	read := remoteRead(remoteRoot, remoteText)
	list := remoteList(remoteEntry())
	note := remoteRead("skill://private-marker/review/notes.txt", "A note.")
	for _, tc := range []struct {
		name, body, entry, status string
		listed                    bool
	}{
		{"root only", captureJSON(list, note, read, blob), "verified", "scanned", true},
		{"decoded blob", captureJSON(list, blob), "verified", "scanned", true},
		{"direct dynamic", captureJSON(get, read, read), "frontmatter_only", "scanned", false},
		{"only supporting file", captureJSON(list, note), "not_read", "not_read", true},
		{"no reads", captureJSON(list), "not_read", "not_read", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			report, err := InventorySkillCapture(t.Context(), saveCapture(t, tc.body), func(ctx context.Context, content string) ([]SkillFinding, error) {
				calls++
				require.Equal(t, remoteText, content)
				require.NoError(t, ctx.Err())
				return []SkillFinding{{RuleID: "TEST_001", Severity: 3, Line: 8}}, nil
			})
			require.NoError(t, err)
			require.False(t, report.Partial)
			require.Len(t, report.Instructions.Skills, 1)
			s := report.Instructions.Skills[0]
			require.Equal(t, tc.listed, s.Listed)
			require.Equal(t, tc.entry, s.EntryStatus)
			require.NotNil(t, s.Scan)
			require.Equal(t, tc.status, s.Scan.Status)
			if tc.status == "scanned" {
				require.Equal(t, 1, calls)
				require.Len(t, s.Scan.Findings, 1)
			} else {
				require.Zero(t, calls)
				require.Empty(t, s.Scan.Findings)
			}
			raw, err := json.Marshal(report)
			require.NoError(t, err)
			for _, marker := range []string{privateNote, "notes.txt", "skill://", "sha256:", "Read the notes.", "A note."} {
				require.NotContains(t, string(raw), marker)
			}
		})
	}
}

func TestInventoryScanSkillsIncomplete(t *testing.T) {
	entry := remoteEntry()
	entry["resources"] = "dynamic"
	other := remoteEntry()
	other["uri"], other["resources"] = "skill://other/review/SKILL.md", "dynamic"
	list := remoteList(remoteEntry())
	read := remoteRead(remoteRoot, remoteText)
	req, _, found := strings.Cut(read, "},{")
	require.True(t, found)
	bad := remoteRead(remoteRoot, strings.Replace(remoteText, "notes", "tasks", 1))
	for _, tc := range []struct{ name, body, issue string }{
		{"mismatch then good", captureJSON(list, bad, read), "digest_mismatch"},
		{"good then mismatch", captureJSON(list, read, bad), "digest_mismatch"},
		{"ambiguous", captureJSON(remoteList(entry, other), read), "ambiguous_name"},
		{"unknown URI", captureJSON(list, read, remoteRead("skill://other/review/SKILL.md", remoteText)), "unbound_resource"},
		{"missing response", captureJSON(list, read, req+"}"), "missing_response"},
		{"changing dynamic body", captureJSON(remoteList(entry), read, bad), "conflicting_skill_reads"},
		{"dynamic header", captureJSON(remoteList(entry), remoteRead(remoteRoot, strings.Replace(remoteText, privateNote, "changed", 1))), "frontmatter_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := InventorySkillCapture(t.Context(), saveCapture(t, tc.body), func(context.Context, string) ([]SkillFinding, error) {
				t.Fatal("handed an ambiguous resource to the scanner")
				return nil, nil
			})
			require.NoError(t, err)
			require.True(t, report.Partial)
			require.Contains(t, report.Instructions.Issues, tc.issue)
			require.NotEmpty(t, report.Instructions.Skills)
			for _, s := range report.Instructions.Skills {
				require.NotNil(t, s.Scan)
				require.Equal(t, "incomplete_capture", s.Scan.Status)
				require.Empty(t, s.Scan.Findings)
				if tc.issue == "conflicting_skill_reads" {
					require.Equal(t, "frontmatter_only", s.EntryStatus, "both reads match the advertised header")
					normal, err := InventoryCapture(t.Context(), saveCapture(t, tc.body), "")
					require.NoError(t, err)
					require.False(t, normal.Partial)
					require.Nil(t, normal.Instructions.Skills[0].Scan)
				}
			}
		})
	}
}

func skillScanCapture(t *testing.T, count, size int) string {
	t.Helper()
	entries := make([]object, count)
	pairs := []string{""}
	for i := range entries {
		name := fmt.Sprintf("item-%02d", count-i)
		uri := "skill://" + name + "/SKILL.md"
		header := "---\nname: " + name + "\ndescription: test\n---\n"
		text := header + strings.Repeat("x", size-len(header))
		entries[i] = object{"uri": uri, "resources": "dynamic", "frontmatter": object{"name": name, "description": "test"}}
		pairs = append(pairs, remoteRead(uri, text))
	}
	pairs[0] = remoteList(entries...)
	return saveCapture(t, captureJSON(pairs...))
}

func TestInventoryScanSkillsBudgets(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		count, size, allowed int
	}{
		{"exact limit", 4, 64 << 10, 4},
		{"one too large", 1, (64 << 10) + 1, 0},
		{"total bytes", 5, 64 << 10, 4},
		{"entry count", 17, 80, 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			path := skillScanCapture(t, tc.count, tc.size)
			report, err := InventorySkillCapture(t.Context(), path, func(_ context.Context, content string) ([]SkillFinding, error) {
				calls++
				require.Len(t, content, tc.size)
				return nil, nil
			})
			require.NoError(t, err)
			require.Equal(t, tc.allowed, calls)
			require.Equal(t, tc.count != tc.allowed, report.Partial)
			require.Len(t, report.Instructions.Skills, tc.count)
			for i, s := range report.Instructions.Skills {
				require.NotNil(t, s.Scan)
				if i < tc.allowed {
					require.Equal(t, "scanned", s.Scan.Status)
				} else {
					require.Equal(t, "limit", s.Scan.Status)
					require.Contains(t, report.Instructions.Issues, "skill_scan_limit")
				}
			}
		})
	}
}

func TestInventoryScanSkillsFailure(t *testing.T) {
	// Entries and reads arrive in reverse order. An incomplete scan must
	// neither displace evidence onto another skill nor block the next scan.
	path := skillScanCapture(t, 2, 100)
	report, err := InventorySkillCapture(t.Context(), path, func(_ context.Context, content string) ([]SkillFinding, error) {
		if strings.Contains(content, "name: item-01") {
			return []SkillFinding{{RuleID: "TEST_001", Severity: 3, Line: 4}}, errors.New(privateNote)
		}
		return []SkillFinding{{RuleID: "TEST_002", Severity: 2, Line: 5}}, nil
	})
	require.NoError(t, err)
	require.True(t, report.Partial)
	require.Contains(t, report.Instructions.Issues, "skill_scan_incomplete")
	skills := report.Instructions.Skills
	require.Len(t, skills, 2)
	require.Equal(t, "item-01", skills[0].Name)
	require.Equal(t, "incomplete", skills[0].Scan.Status)
	require.Equal(t, []SkillFinding{{RuleID: "TEST_001", Severity: 3, Line: 4}}, skills[0].Scan.Findings)
	require.Equal(t, "item-02", skills[1].Name)
	require.Equal(t, "scanned", skills[1].Scan.Status)
	require.Equal(t, []SkillFinding{{RuleID: "TEST_002", Severity: 2, Line: 5}}, skills[1].Scan.Findings)
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(raw), privateNote)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	report, err = InventorySkillCapture(ctx, path, func(context.Context, string) ([]SkillFinding, error) {
		calls++
		cancel()
		return nil, nil
	})
	require.Equal(t, 1, calls)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, report)
}

func TestInventoryScanSkillsLimitDoesNotMaskOtherEntries(t *testing.T) {
	other := object{"uri": "skill://book/SKILL.md", "frontmatter": object{"name": "book", "description": "test"}, "resources": "dynamic"}
	big := "---\nname: book\ndescription: test\n---\n" + strings.Repeat("x", 64<<10)
	path := saveCapture(t, captureJSON(remoteList(other, remoteEntry()), remoteRead("skill://book/SKILL.md", big), remoteRead(remoteRoot, remoteText)))
	report, err := InventorySkillCapture(t.Context(), path, func(_ context.Context, content string) ([]SkillFinding, error) {
		require.Equal(t, remoteText, content)
		return nil, nil
	})
	require.NoError(t, err)
	require.True(t, report.Partial)
	require.Equal(t, "limit", report.Instructions.Skills[0].Scan.Status)
	require.Equal(t, "scanned", report.Instructions.Skills[1].Scan.Status)
}

func TestInventoryScanSkillsOutputLimits(t *testing.T) {
	path := skillScanCapture(t, 1, 100)
	report, err := InventorySkillCapture(t.Context(), path, func(context.Context, string) ([]SkillFinding, error) {
		out := []SkillFinding{{RuleID: "unsafe\nlabel", Line: 1}, {RuleID: "BAD", Severity: 6, Line: 1}}
		for line := 1; line <= 129; line++ {
			out = append(out, SkillFinding{RuleID: "TEST_001", Severity: 2, Line: line})
		}
		return out, nil
	})
	require.NoError(t, err)
	require.True(t, report.Partial)
	scan := report.Instructions.Skills[0].Scan
	require.Equal(t, "incomplete", scan.Status)
	require.Len(t, scan.Findings, 128)
	require.Equal(t, "TEST_001", scan.Findings[0].RuleID)
	require.Equal(t, 128, scan.Findings[127].Line)
	require.Contains(t, report.Instructions.Issues, "skill_findings_limit")
}

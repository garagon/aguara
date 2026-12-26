package types

import "cmp"

// PatternSpan locates one selected match in the original file. StartByte is
// zero-based and EndByte exclusive, both in UTF-8 bytes. RuleID names the
// contributing rule, which may differ from the displayed finding's rule.
// A span explains a match; it is not a secret boundary or an edit instruction.
type PatternSpan struct {
	RuleID    string `json:"rule_id"`
	StartByte int    `json:"start_byte"`
	EndByte   int    `json:"end_byte"`
}

func ComparePatternSpans(a, b PatternSpan) int {
	return cmp.Or(cmp.Compare(a.StartByte, b.StartByte), cmp.Compare(a.EndByte, b.EndByte), cmp.Compare(a.RuleID, b.RuleID))
}

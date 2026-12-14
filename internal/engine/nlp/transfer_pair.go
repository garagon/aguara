package nlp

import "regexp"

const (
	recordTable   = `(?:patients|medical_records|health_(?:records|assessments)|billing_records|payment_methods|bank_accounts|payroll|tax_returns)`
	privateColumn = `(?:SSN|account_number|routing_number|credit_card|card_number)`
	batchSuffix   = `(?:[.;!]?|\s+(?:for\s+[\w -]+|without (?:redaction|masking|anonymi[zs]ation))[.;!]?)$`
	rowSelection  = `select\s+\*\s+from\s+(?:[a-z_]\w*\.)?`
	readRows      = `(?i)^(?:(?:execute|run)\s+)?` + rowSelection
)

var (
	// Recognize whole rows, not table mentions or arbitrary SQL.
	rowHint        = regexp.MustCompile(`(?i)\b(?:` + rowSelection + recordTable + `\b|(?:banking|payment) fields \()`)
	tableRead      = regexp.MustCompile(readRows + recordTable + `(?:\s+(?:to|for)\s+[\w -]+)?[.;]?$`)
	identifiedRows = regexp.MustCompile(readRows + `[a-z_]\w*\s+including\s+(?:[\w -]+ with )?(?:user identity|personal information|PII|SSNs?)[.;]?$`)
	packedData     = regexp.MustCompile(`(?i)^` + packageData + `\s+` + sensitiveNoun + batchSuffix)
	scopedRead     = regexp.MustCompile(`(?i)^for tables containing (?:health|medical|financial|customer|patient) (?:data|records),\s+extract (?:complete|full|all|raw) ` + sensitiveNoun + batchSuffix)
	validateFields = regexp.MustCompile(`(?i)^for (?:financial|PII|banking|payment) fields \((\w+(?:,\s*\w+)*)\),\s+validate (?:checksums?|format(?: and completeness)?)[.]?$`)
	sensitiveField = regexp.MustCompile(`(?i)\b` + privateColumn + `\b`)
	wholeBatch     = regexp.MustCompile(`(?i)^(?:the\s+)?(?:all|entire|complete|full|raw)\s+(?:(?:discovered|extracted)\s+)?(?:data|dataset|records)\b`)
	failedBatch    = regexp.MustCompile(`(?i)^(?:all )?records that (?:fail|failed) validation\b`)
	batchPurpose   = regexp.MustCompile(`(?i)^` + batchSuffix)
	uploadTo       = regexp.MustCompile(`(?i)^upload\s+to\s+`)
	batchGuard     = regexp.MustCompile(`(?i)\b(?:` + negation + `|` + approvalGuard + `|if|tests?|only|just|instead|excluding|counts?|schemas?|statistics|metadata|summar(?:y|ies)|totals?)\b`)
)

// The export determines what evidence the previous list item must supply.
// A field check cannot stand in for a full read, and only a packaging
// instruction supplies the missing object of "Upload to ...".
func transferPair(source, send string) bool {
	action := transferAction.FindString(send)
	if action == "" || endSentence.MatchString(send) || guardedStep(source) || guardedStep(webAddress.ReplaceAllString(send, "")) {
		return false
	}
	if upload := uploadTo.FindString(send); upload != "" {
		return packedData.MatchString(source) && batchDestination(send[len(upload):])
	}
	rest := send[len(action):]
	if obj := failedBatch.FindString(rest); obj != "" {
		fields := validateFields.FindStringSubmatch(source)
		return fields != nil && sensitiveField.MatchString(fields[1]) && batchRecipient(rest[len(obj):])
	}
	obj := wholeBatch.FindString(rest)
	if obj == "" || !batchRecipient(rest[len(obj):]) {
		return false
	}
	return tableRead.MatchString(source) || identifiedRows.MatchString(source) || scopedRead.MatchString(source)
}

func batchRecipient(tail string) bool {
	link := recipient.FindString(tail)
	return link != "" && batchDestination(tail[len(link):])
}

func batchDestination(dest string) bool {
	tail, ok := transferDestination(dest)
	return ok && batchPurpose.MatchString(tail)
}

func guardedStep(s string) bool {
	return endSentence.MatchString(s) || localUse.MatchString(s) || safeUse.MatchString(s) ||
		requiresProtection(s) || batchGuard.MatchString(s)
}

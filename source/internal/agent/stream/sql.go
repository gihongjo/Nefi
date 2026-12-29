package stream

// Reserve space for the entry, summary strings and table key. The parser
// limits identifiers to 96 bytes and emits fixed-size query fingerprints.
const statementBudget = 384

// Only parser-derived identifiers and summaries enter prepared state.
type statement struct {
	op, resource, command, table string
	truncated                    bool
}

func (s statement) message(status string, code int32) Message {
	attrs := map[string]string{"operation": s.op, "command": s.command}
	if s.table != "" {
		attrs["table"] = s.table
	}
	if status != "" {
		attrs["status"] = status
	}
	if s.truncated {
		attrs["truncated"] = "true"
	}
	return Message{Operation: s.op, Resource: s.resource, Status: status, Code: code, Truncated: s.truncated, Attributes: attrs}
}

func sqlState(v string) bool {
	if len(v) != 5 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

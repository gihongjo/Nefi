// Package natsparse extracts metadata-only NATS protocol summaries.
package natsparse

import (
	"bytes"
	"strconv"
	"strings"
)

const (
	maxNATSSubjectLen  = 96
	statusObserved     = "OBSERVED"
	statusError        = "ERROR"
	operationPublish   = "PUBLISH"
	operationRequest   = "REQUEST"
	operationSubscribe = "SUBSCRIBE"
	operationMessage   = "MESSAGE"
)

type Message struct {
	Operation  string
	Resource   string
	Subject    string
	Queue      string
	ReplyTo    string
	Status     string
	StatusCode int32
	Error      bool
	Truncated  bool
	// A display label is not an identity if sanitization changed its bytes.
	InexactSubject bool
	InexactReply   bool
}

// Parse returns metadata from a NATS protocol line. For PUB/MSG it only reads
// command lines and never returns message body bytes.
func Parse(payload []byte) *Message {
	remaining := payload
	for lineNo := 0; lineNo < 8 && len(remaining) > 0; lineNo++ {
		line, rest, truncated := nextLine(remaining)
		msg := parseLine(line, truncated)
		if msg != nil {
			return msg
		}
		if truncated || !isSkippableControlLine(line) {
			return nil
		}
		remaining = rest
	}
	return nil
}

func parseLine(line []byte, truncated bool) *Message {
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return nil
	}
	return parseFields(strings.ToUpper(fields[0]), fields, truncated)
}

func parseFields(command string, fields []string, truncated bool) *Message {
	switch command {
	case "PUB":
		if len(fields) != 3 && len(fields) != 4 {
			return nil
		}
		if !validByteCount(fields[len(fields)-1]) {
			return nil
		}
		operation := operationPublish
		replyTo := ""
		if len(fields) == 4 {
			operation = operationRequest
			replyTo = fields[2]
		}
		return subjectMessage(operation, fields[1], "", replyTo, truncated)
	case "SUB":
		if len(fields) != 3 && len(fields) != 4 {
			return nil
		}
		queue := ""
		if len(fields) == 4 {
			queue = fields[2]
		}
		return subjectMessage(operationSubscribe, fields[1], queue, "", truncated)
	case "MSG":
		if len(fields) != 4 && len(fields) != 5 {
			return nil
		}
		if !validByteCount(fields[len(fields)-1]) {
			return nil
		}
		replyTo := ""
		if len(fields) == 5 {
			replyTo = fields[3]
		}
		return subjectMessage(operationMessage, fields[1], "", replyTo, truncated)
	case "-ERR":
		return &Message{
			Operation:  "ERROR",
			Resource:   "status:error",
			Status:     statusError,
			StatusCode: 1,
			Error:      true,
			Truncated:  truncated,
		}
	default:
		return nil
	}
}

func isSkippableControlLine(line []byte) bool {
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return true
	}
	switch strings.ToUpper(fields[0]) {
	case "CONNECT", "INFO", "PING", "PONG", "+OK":
		return true
	default:
		return false
	}
}

func validByteCount(value string) bool {
	n, err := strconv.Atoi(value)
	return err == nil && n >= 0
}

func subjectMessage(operation string, subject string, queue string, replyTo string, truncated bool) *Message {
	safeSubject, subjectTruncated := sanitizeNATSField([]byte(subject))
	safeQueue, queueTruncated := sanitizeNATSField([]byte(queue))
	safeReplyTo, replyToTruncated := sanitizeNATSField([]byte(replyTo))
	resource := "(unknown)"
	if safeSubject != "" {
		resource = "subject:" + safeSubject
	}
	return &Message{
		Operation:      operation,
		Resource:       resource,
		Subject:        safeSubject,
		Queue:          safeQueue,
		ReplyTo:        safeReplyTo,
		Status:         statusObserved,
		Truncated:      truncated || subjectTruncated || queueTruncated || replyToTruncated,
		InexactSubject: safeSubject != subject,
		InexactReply:   safeReplyTo != replyTo,
	}
}

func Attributes(msg *Message) map[string]string {
	if msg == nil {
		return nil
	}
	attrs := make(map[string]string, 6)
	if msg.Operation != "" {
		attrs["command"] = msg.Operation
	}
	if direction := directionForOperation(msg.Operation); direction != "" {
		attrs["direction"] = direction
	}
	if msg.Subject != "" {
		attrs["subject"] = msg.Subject
	}
	if msg.Queue != "" {
		attrs["queue"] = msg.Queue
	}
	if msg.ReplyTo != "" {
		attrs["reply_to"] = msg.ReplyTo
	}
	if msg.Status != "" && msg.Status != statusObserved {
		attrs["status"] = msg.Status
	}
	if msg.Truncated {
		attrs["truncated"] = "true"
	}
	if len(attrs) == 0 {
		return nil
	}
	return attrs
}

func directionForOperation(operation string) string {
	switch operation {
	case operationPublish, operationRequest:
		return "producer"
	case operationSubscribe, operationMessage:
		return "consumer"
	default:
		return ""
	}
}

func nextLine(payload []byte) ([]byte, []byte, bool) {
	if len(payload) == 0 {
		return nil, nil, false
	}
	if idx := bytes.Index(payload, []byte("\r\n")); idx >= 0 {
		return payload[:idx], payload[idx+2:], false
	}
	return payload, nil, true
}

func sanitizeNATSField(raw []byte) (string, bool) {
	truncated := false
	if len(raw) > maxNATSSubjectLen {
		raw = raw[:maxNATSSubjectLen]
		truncated = true
	}
	out := make([]byte, 0, len(raw)+3)
	for _, c := range raw {
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '.' || c == '_' || c == '-' || c == '*' || c == '>':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	if truncated {
		out = append(out, "..."...)
	}
	return string(out), truncated
}

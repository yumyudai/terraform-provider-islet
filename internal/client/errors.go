package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

const redactedPlaceholder = "[REDACTED]"

// ScrubSecret replaces every occurrence of secret in s with [REDACTED].
func ScrubSecret(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, redactedPlaceholder)
}

// APIError represents a non-2xx JSON or HTTP error returned by the islet API.
type APIError struct {
	Status      int
	Code        string
	Message     string
	Suggestions []string
	RetryAfter  int
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "islet api error (status %d", e.Status)
	if e.Code != "" {
		fmt.Fprintf(&b, ", code %s", e.Code)
	}
	b.WriteString(")")
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if len(e.Suggestions) > 0 {
		b.WriteString(" (suggestions: ")
		b.WriteString(strings.Join(e.Suggestions, "; "))
		b.WriteString(")")
	}
	if e.RetryAfter > 0 {
		fmt.Fprintf(&b, " [retry after %ds]", e.RetryAfter)
	}
	return b.String()
}

// IsNotFound reports whether the API returned HTTP 404 Not Found.
func (e *APIError) IsNotFound() bool {
	return e != nil && e.Status == http.StatusNotFound
}

type scrubbedError struct {
	msg    string
	causes []error
}

func (e *scrubbedError) Error() string   { return e.msg }
func (e *scrubbedError) Unwrap() []error { return e.causes }

// scrubbedNetError preserves the net.Error interface only when the original error matched net.Error.
type scrubbedNetError struct {
	scrubbedError
	timeout   bool
	temporary bool
}

func (e *scrubbedNetError) Timeout() bool { return e.timeout }

// Deprecated: mirrors net.Error.Temporary from the wrapped network error.
func (e *scrubbedNetError) Temporary() bool { return e.temporary }

func scrubAPIError(e *APIError, secret string) *APIError {
	if e == nil || secret == "" {
		return e
	}
	e.Code = ScrubSecret(e.Code, secret)
	e.Message = ScrubSecret(e.Message, secret)
	if len(e.Suggestions) > 0 {
		scrubbed := make([]string, len(e.Suggestions))
		for i, s := range e.Suggestions {
			scrubbed[i] = ScrubSecret(s, secret)
		}
		e.Suggestions = scrubbed
	}
	return e
}

func errorChainContains(err error, secret string) bool {
	if err == nil || secret == "" {
		return false
	}
	if strings.Contains(err.Error(), secret) {
		return true
	}
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range u.Unwrap() {
			if errorChainContains(sub, secret) {
				return true
			}
		}
		return false
	}
	if u, ok := err.(interface{ Unwrap() error }); ok {
		return errorChainContains(u.Unwrap(), secret)
	}
	return false
}

func safeSentinels(err error) []error {
	var causes []error
	for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, io.EOF} {
		if errors.Is(err, sentinel) {
			causes = append(causes, sentinel)
		}
	}
	return causes
}

func scrubError(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		scrubAPIError(apiErr, secret)
		if !errorChainContains(err, secret) {
			return err
		}
		causes := safeSentinels(err)
		causes = append(causes, apiErr)
		return &scrubbedError{
			msg:    ScrubSecret(err.Error(), secret),
			causes: causes,
		}
	}
	if !errorChainContains(err, secret) {
		return err
	}
	base := scrubbedError{
		msg:    ScrubSecret(err.Error(), secret),
		causes: safeSentinels(err),
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &scrubbedNetError{
			scrubbedError: base,
			timeout:       netErr.Timeout(),
			temporary:     netErr.Temporary(),
		}
	}
	return &base
}

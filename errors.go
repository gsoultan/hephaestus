package hephaestus

import "errors"

// Code classifies an error so callers can handle it without matching text.
type Code string

// The error codes.
const (
	CodeInvalidPolicy    Code = "invalid_policy"
	CodeInvalidBundle    Code = "invalid_bundle"
	CodeInvalidInput     Code = "invalid_input"
	CodeUnsupportedMedia Code = "unsupported_media"
	CodeCanceled         Code = "canceled"
)

// Error is the error type the engine returns.
type Error struct {
	Code Code
	Msg  string
	Err  error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return "hephaestus: " + e.Msg + ": " + e.Err.Error()
	}
	return "hephaestus: " + e.Msg
}

func (e *Error) Unwrap() error { return e.Err }

// CodeOf returns the code of err, or "" if err is not an *Error.
func CodeOf(err error) Code {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}

func newError(c Code, msg string, err error) *Error { return &Error{Code: c, Msg: msg, Err: err} }

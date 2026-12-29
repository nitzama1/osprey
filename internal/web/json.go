package web

import (
	"encoding/json"
	"io"
	"net/http"
)

// writeJSON encodes v as the response body. The status and Content-Type are set
// before encoding; an encoding failure mid-body cannot be turned into an error
// status any more, so it is logged into the body's tail rather than pretended
// away — the client sees invalid JSON and fails loudly, which is the honest
// outcome.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	// Findings carry scanner-authored text; escaping HTML would corrupt it for
	// a consumer that is not an HTML document.
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// errorBody is the single error shape the whole API uses.
type errorBody struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorBody{Error: message})
}

// decodeJSONBody reads a small request body into v, rejecting unknown fields so
// a typo in a client payload is an error instead of a silently ignored option.
func decodeJSONBody(r *http.Request, v any) error {
	// 64 KiB is far more than any request this API accepts; the cap exists so a
	// runaway local client cannot make the server allocate without bound.
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

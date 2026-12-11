package ctap

import (
	"context"
	"errors"
)

const (
	defaultMaxMsgSize = 1024
	requestOverhead   = 160 // rpId, clientDataHash, options, keys; generous
	descriptorBytes   = 24  // CBOR cost of one descriptor without the id bytes
)

// SplitAllowList removes ids that the device cannot take (longer than MaxCredentialIDLength) and
// splits the rest into batches that fit MaxCredentialCountInList and MaxMsgSize. A zero limit in
// info means the device did not report it: the count is then unbounded.
func SplitAllowList(info Info, allow [][]byte) [][][]byte {
	budget := int(info.MaxMsgSize)
	if budget == 0 {
		budget = defaultMaxMsgSize
	}
	budget -= requestOverhead
	var batches [][][]byte
	var cur [][]byte
	used := 0
	for _, id := range allow {
		if len(id) == 0 || len(id) > maxCredentialID || (info.MaxCredentialIDLength != 0 && uint(len(id)) > info.MaxCredentialIDLength) {
			continue
		}
		cost := len(id) + descriptorBytes
		full := info.MaxCredentialCountInList != 0 && uint(len(cur)) >= info.MaxCredentialCountInList
		if len(cur) > 0 && (full || used+cost > budget) {
			batches = append(batches, cur)
			cur, used = nil, 0
		}
		cur = append(cur, id)
		used += cost
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// GetAssertionBatched sends one request for each batch of SplitAllowList until a batch gives an
// assertion. ErrNoCredentials from a batch moves to the next one; it is the result when every batch fails.
// An empty allow list gives ErrNoCredentials without a request.
func GetAssertionBatched(ctx context.Context, ch CBORer, info Info, req AssertionRequest, onKeepalive func(status byte)) (Assertion, error) {
	for _, batch := range SplitAllowList(info, req.AllowList) {
		r := req
		r.AllowList = batch
		a, err := GetAssertion(ctx, ch, r, onKeepalive)
		if err == nil {
			return a, nil
		}
		if !errors.Is(err, ErrNoCredentials) {
			return Assertion{}, err
		}
	}
	return Assertion{}, &StatusError{Code: StatusNoCredentials}
}

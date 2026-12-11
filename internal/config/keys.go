package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// ErrBadKey means that a JSON file has a duplicate key or a key that differs from a known key only by case.
var ErrBadKey = errors.New("invalid key")

var configKeys = jsonKeys(reflect.TypeOf(Config{}))

func jsonKeys(t reflect.Type) []string {
	var keys []string
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}

// CheckKeys checks the top-level keys of a JSON object against known: a known key must match exactly and must
// not repeat, and no other key may differ from a known key only by case. Unknown keys are allowed.
// It returns nil when data is not an object: the decoder reports that error.
func CheckKeys(data []byte, known []string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil
		}
		for _, k := range known {
			switch {
			case key == k:
				if seen[k] {
					return fmt.Errorf("%w: duplicate key %q", ErrBadKey, key)
				}
				seen[k] = true
			case strings.EqualFold(key, k):
				return fmt.Errorf("%w: key %q must be written %q", ErrBadKey, key, k)
			}
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil
		}
	}
	return nil
}

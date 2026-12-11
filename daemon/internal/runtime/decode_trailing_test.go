package runtime

import "testing"

func TestDecodeJSONObjectRejectsTrailingData(t *testing.T) {
	rejected := []string{
		`{"a":1} {"b":2}`,
		`{"a":1} garbage`,
		`{"a":1}}`,
		`{"a":1} [`,
		`{"a":1}x`,
		`{"a":1},`,
	}
	for _, raw := range rejected {
		if obj, err := decodeJSONObject([]byte(raw)); err == nil {
			t.Errorf("decodeJSONObject(%q) = %v, want error for trailing data", raw, obj)
		}
	}

	accepted := []string{
		`{"a":1}`,
		"{\"a\":1}\n",
		" \t{\"a\":1} \r\n\t ",
	}
	for _, raw := range accepted {
		if _, err := decodeJSONObject([]byte(raw)); err != nil {
			t.Errorf("decodeJSONObject(%q) returned %v, want nil", raw, err)
		}
	}
}

func TestValidateManifestBytesRejectsTrailingGarbage(t *testing.T) {
	raw := append(validBoincManifestJSON(), []byte(" garbage")...)
	if _, err := ValidateManifestBytes(raw); err == nil {
		t.Fatal("ValidateManifestBytes accepted a manifest followed by trailing garbage")
	}
}

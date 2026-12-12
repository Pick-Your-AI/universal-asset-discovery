package collectors

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScrubMapSecretsRecursesIntoNestedArrays(t *testing.T) {
	var body map[string]any
	raw := `{
		"hosts": [[{"hardware_serial": "SER123", "token": "tok", "hostname": "h1"}]],
		"a": {"b": [[{"password": "p", "keep": 1}], [[{"api_key": "k"}]]]},
		"ok": [{"token": "x"}, "plain", 3]
	}`
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatal(err)
	}

	out, err := json.Marshal(scrubMapSecrets(body))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, secret := range []string{"SER123", "tok", "hardware_serial", "password", "api_key", `"x"`} {
		if strings.Contains(got, secret) {
			t.Errorf("scrubbed output still contains %s: %s", secret, got)
		}
	}
	want := `{"a":{"b":[[{"keep":1}],[[{}]]]},"hosts":[[{"hostname":"h1"}]],"ok":[{},"plain",3]}`
	if got != want {
		t.Errorf("scrubbed output = %s, want %s", got, want)
	}
}

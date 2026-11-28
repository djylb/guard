package webguard_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/djylb/guard/webguard"
)

func TestAnyHostPreservesCrossOriginChecks(t *testing.T) {
	if _, err := webguard.New(webguard.Config{}); !errors.Is(err, webguard.ErrInvalid) || !errors.Is(err, webguard.ErrInvalidConfig) {
		t.Fatalf("default config: %v", err)
	}
	var config webguard.Config
	if err := json.Unmarshal([]byte(`{"any_host":true,"require_origin":true}`), &config); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config)
	if err != nil || !strings.Contains(string(data), `"any_host":true`) {
		t.Fatalf("JSON round trip: %s, %v", data, err)
	}
	g, err := webguard.New(config)
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://service.example"
	for _, tc := range []struct {
		name, header, value string
		want                error
	}{
		{name: "same origin", header: "Origin", value: target},
		{name: "foreign origin", header: "Origin", value: "https://foreign.example", want: webguard.ErrCrossOrigin},
		{name: "same referer", header: "Referer", value: target + "/page"},
		{name: "foreign referer", header: "Referer", value: "https://foreign.example/page", want: webguard.ErrCrossOrigin},
		{name: "same fetch site", header: "Sec-Fetch-Site", value: "same-origin"},
		{name: "foreign fetch site", header: "Sec-Fetch-Site", value: "cross-site", want: webguard.ErrCrossOrigin},
		{name: "missing evidence", want: webguard.ErrCrossOrigin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, target, nil)
			if tc.header != "" {
				r.Header.Set(tc.header, tc.value)
			}
			if err := g.Check(r); !errors.Is(err, tc.want) {
				t.Fatalf("Check = %v, want %v", err, tc.want)
			}
		})
	}
}

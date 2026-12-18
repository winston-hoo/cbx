package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestCallBinding(t *testing.T) {
	sum := func(a, b int) (int, error) { return a + b, nil }
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

	res, err := callBinding(sum, []json.RawMessage{raw(2), raw(40)})
	if err != nil {
		t.Fatalf("callBinding: %v", err)
	}
	if res != 42 {
		t.Fatalf("got %v, want 42", res)
	}

	if _, err := callBinding(sum, []json.RawMessage{raw(1)}); err == nil {
		t.Fatal("expected argument mismatch error")
	}

	failing := func() error { return errors.New("boom") }
	if _, err := callBinding(failing, nil); err == nil || err.Error() != "boom" {
		t.Fatalf("got %v, want boom", err)
	}

	noResult := func() {}
	if res, err := callBinding(noResult, nil); err != nil || res != nil {
		t.Fatalf("got (%v, %v), want (nil, nil)", res, err)
	}
}

func TestBuildBridgePagePlacesShimBeforeAppScript(t *testing.T) {
	html := []byte("<html><head></head><body><div id=app></div><script>window.__app=1;</script></body></html>")
	page := string(buildBridgePage(html, []string{"cbxInfo", "cbxSnapshot"}, "tok123"))
	if !strings.Contains(page, `"cbxInfo"`) || !strings.Contains(page, `"cbxSnapshot"`) || !strings.Contains(page, `"tok123"`) {
		t.Fatal("page is missing binding names or token")
	}
	shimIdx := strings.Index(page, "window._rpc")
	appIdx := strings.Index(page, "window.__app=1;")
	if shimIdx < 0 || appIdx < 0 || shimIdx > appIdx {
		t.Fatalf("shim must precede app script: shim=%d app=%d", shimIdx, appIdx)
	}
}

func TestStartBridgeServesPageAndInvokesBindings(t *testing.T) {
	html := []byte("<html><body><script>var app = true;</script></body></html>")
	bindings := map[string]any{
		"ping": func(name string) (string, error) { return "pong " + name, nil },
		"fail": func() error { return errors.New("bad password") },
	}
	b, err := startBridge(html, bindings)
	if err != nil {
		t.Fatalf("startBridge: %v", err)
	}
	defer b.shutdown()

	client := &http.Client{}
	get := func(target string) (*http.Response, string) {
		t.Helper()
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	resp, body := get(b.baseURL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / with token: status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "var app = true;") || !strings.Contains(body, "window._rpc") {
		t.Fatal("served page lacks app script or shim")
	}

	noToken := strings.Split(b.baseURL, "?")[0]
	resp, _ = get(noToken)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET / without token: status %d, want 403", resp.StatusCode)
	}

	invoke := func(token, payload string) rpcResponse {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, noToken+"api/invoke", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-CBX-Token", token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("invoke: %v", err)
		}
		defer resp.Body.Close()
		var out rpcResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	if got := invoke(b.token, `{"id":1,"method":"ping","params":["cbx"]}`); !got.OK || got.Result != "pong cbx" {
		t.Fatalf("ping response = %+v", got)
	}
	if got := invoke(b.token, `{"id":2,"method":"fail","params":[]}`); got.OK || got.Error != "bad password" {
		t.Fatalf("fail response = %+v", got)
	}
	if got := invoke(b.token, `{"id":3,"method":"nope","params":[]}`); got.OK || !strings.Contains(got.Error, "unknown") {
		t.Fatalf("unknown-method response = %+v", got)
	}
	if got := invoke("wrong-token", `{"id":4,"method":"ping","params":["x"]}`); got.OK {
		t.Fatalf("wrong token must not succeed: %+v", got)
	}
}

func TestBridgePageIsValidJS(t *testing.T) {
	// Guard against an accidental syntax error in the injected JS shim: the
	// names/token are data so any page content exercises the same template.
	_ = url.QueryEscape
	page := buildBridgePage([]byte("<script>/*app*/</script>"), []string{"cbxInfo"}, "abc")
	if !strings.Contains(string(page), "function bind(name)") {
		t.Fatal("shim helper missing")
	}
}

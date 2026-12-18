package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"time"
)

// rpcRequest mirrors the JSON payload that the go-webview2 Bind shim sends via
// window.external.invoke.
type rpcRequest struct {
	ID     int               `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

type rpcResponse struct {
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// bridgeHost runs a loopback-only HTTP server that serves the embedded front
// end and dispatches binding calls. It is used as a fallback when the system's
// WebView2 runtime cannot create a controller (for example inside restricted
// desktop sessions where WebView2's browser process is blocked): the same UI is
// then shown in an Edge/Chrome --app window.
type bridgeHost struct {
	srv      *http.Server
	ln       net.Listener
	token    string
	baseURL  string
	bindings map[string]any
}

func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// buildBridgePage injects the transport shim in front of the first script so
// that the rest of the page can keep calling the same cbx* globals it uses
// under WebView2.
func buildBridgePage(html []byte, names []string, token string) []byte {
	nameJSON, _ := json.Marshal(names)
	tokenJSON, _ := json.Marshal(token)
	shim := `<script>
(function(){
  var TOKEN = ` + string(tokenJSON) + `;
  var RPC = window._rpc = (window._rpc || {nextSeq: 1});
  var external = {
    invoke: function(payload){
      var d;
      try { d = JSON.parse(payload); } catch (e) { return; }
      fetch('/api/invoke', {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CBX-Token': TOKEN},
        body: payload
      }).then(function(r){ return r.json(); }).then(function(res){
        var p = RPC[d.id];
        if (!p) return;
        if (res && res.ok) p.resolve(res.result);
        else p.reject((res && res.error) ? res.error : '调用失败');
        delete RPC[d.id];
      }).catch(function(err){
        var p = RPC[d.id];
        if (!p) return;
        p.reject(String((err && err.message) || err));
        delete RPC[d.id];
      });
    }
  };
  try {
    Object.defineProperty(window, 'external', {
      value: external, configurable: true, writable: true, enumerable: false
    });
  } catch (e) {
    window.external = external;
  }
  function bind(name){
    window[name] = function(){
      var seq = RPC.nextSeq++;
      var promise = new Promise(function(resolve, reject){
        RPC[seq] = {resolve: resolve, reject: reject};
      });
      window.external.invoke(JSON.stringify({
        id: seq,
        method: name,
        params: Array.prototype.slice.call(arguments)
      }));
      return promise;
    };
  }
  ` + string(nameJSON) + `.forEach(bind);
})();
</script>
`
	s := string(html)
	if i := strings.Index(s, "<script"); i >= 0 {
		return []byte(s[:i] + shim + s[i:])
	}
	if i := strings.LastIndex(s, "</body>"); i >= 0 {
		return []byte(s[:i] + shim + s[i:])
	}
	return []byte(s + shim)
}

// callBinding invokes a bound Go function with decoded JSON arguments using
// the same rules as go-webview2.
func callBinding(fn any, params []json.RawMessage) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			result = nil
			err = fmt.Errorf("绑定调用异常：%v", r)
		}
	}()
	v := reflect.ValueOf(fn)
	if v.Kind() != reflect.Func {
		return nil, errors.New("only functions can be bound")
	}
	numIn := v.Type().NumIn()
	if len(params) != numIn {
		return nil, errors.New("function arguments mismatch")
	}
	args := make([]reflect.Value, 0, numIn)
	for i, raw := range params {
		arg := reflect.New(v.Type().In(i))
		if err := json.Unmarshal(raw, arg.Interface()); err != nil {
			return nil, err
		}
		args = append(args, arg.Elem())
	}
	res := v.Call(args)
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	switch len(res) {
	case 0:
		return nil, nil
	case 1:
		if res[0].Type().Implements(errorType) {
			if !res[0].IsNil() {
				return nil, res[0].Interface().(error)
			}
			return nil, nil
		}
		return res[0].Interface(), nil
	case 2:
		if !res[1].Type().Implements(errorType) {
			return nil, errors.New("second return value must be an error")
		}
		if !res[1].IsNil() {
			return nil, res[1].Interface().(error)
		}
		return res[0].Interface(), nil
	default:
		return nil, errors.New("unexpected number of return values")
	}
}

func (b *bridgeHost) handleInvoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(rpcResponse{Error: "method not allowed"})
		return
	}
	if r.Header.Get("X-CBX-Token") != b.token {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(rpcResponse{Error: "forbidden"})
		return
	}
	defer r.Body.Close()
	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(rpcResponse{Error: "bad request: " + err.Error()})
		return
	}
	fn, ok := b.bindings[req.Method]
	if !ok {
		_ = json.NewEncoder(w).Encode(rpcResponse{Error: "unknown method: " + req.Method})
		return
	}
	// Several bindings open native dialogs or touch the clipboard, which
	// rely on thread-affine Win32 state; pin the goroutine for the call.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	result, err := callBinding(fn, req.Params)
	if err != nil {
		_ = json.NewEncoder(w).Encode(rpcResponse{OK: false, Error: err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(rpcResponse{OK: true, Result: result})
}

func startBridge(html []byte, bindings map[string]any) (*bridgeHost, error) {
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(bindings))
	for name := range bindings {
		names = append(names, name)
	}
	page := buildBridgePage(html, names, token)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &bridgeHost{
		token:    token,
		ln:       ln,
		bindings: bindings,
	}
	b.baseURL = "http://" + ln.Addr().String() + "/?t=" + token

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("t") != token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("/api/invoke", b.handleInvoke)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	b.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
	return b, nil
}

func (b *bridgeHost) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.srv.Shutdown(ctx)
}

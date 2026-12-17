package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rpcProtocolVersionV10 = "1.0"
	rpcProtocolVersionV11 = "1.1"
	jsonrpcVersion        = "2.0"
	maxFrameBytes         = 1048576 // 1 MiB
	hostCallTimeout       = 5 * time.Second

	errParse          = -32700
	errInvalidRequest = -32600
	errMethodNotFound = -32601
	errInvalidParams  = -32602
	errInternal       = -32603
)

var errFrameTooLarge = errors.New("ndjson frame exceeds 1 MiB limit")

type rpcErrorObject struct {
	Code    int64           `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErrorObject `json:"error,omitempty"`
}

type initializeParams struct {
	ProtocolVersion     string                 `json:"protocol_version"`
	EddaVersion         string                 `json:"edda_version"`
	PluginID            string                 `json:"plugin_id"`
	GrantedCapabilities []string               `json:"granted_capabilities"`
	SubscribedEvents    []string               `json:"subscribed_events"`
	Settings            map[string]interface{} `json:"settings"`
	Locale              string                 `json:"locale"`
	HostAppID           string                 `json:"host_app_id,omitempty"`
	HostCapabilities    []string               `json:"host_capabilities,omitempty"`
}

type initializeResult struct {
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Name            string   `json:"name,omitempty"`
	Version         string   `json:"version,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty"`
	Policies        []string `json:"policies,omitempty"`
}

type commandExecuteParams struct {
	CommandID string          `json:"command_id"`
	Args      json.RawMessage `json:"args"`
}

type effectiveProtection struct {
	Protected    bool   `json:"protected"`
	Origin       string `json:"origin"`
	OverrideMode string `json:"override_mode"`
}

type contextTabSnapshot struct {
	ExternalID string              `json:"external_id"`
	Title      string              `json:"title"`
	IsActive   bool                `json:"is_active"`
	Protection effectiveProtection `json:"protection"`
}

type contextWindowSnapshot struct {
	ExternalID string               `json:"external_id"`
	IsFocused  bool                 `json:"is_focused"`
	Tabs       []contextTabSnapshot `json:"tabs"`
}

type contextSnapshotV1 struct {
	SchemaVersion   uint32                  `json:"schema_version"`
	ProtectionEpoch uint64                  `json:"protection_epoch"`
	ActiveWindowID  *string                 `json:"active_window_id"`
	ActiveTabID     *string                 `json:"active_tab_id"`
	ActivePaneID    *string                 `json:"active_pane_id"`
	Windows         []contextWindowSnapshot `json:"windows"`
}

type scopeRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type hostScopeNode struct {
	Scope      scopeRef            `json:"scope"`
	Parent     *scopeRef           `json:"parent,omitempty"`
	Label      string              `json:"label"`
	IsActive   bool                `json:"is_active"`
	Protection effectiveProtection `json:"protection"`
}

type hostContextSnapshot struct {
	SchemaVersion    uint32          `json:"schema_version"`
	HostAppID        string          `json:"host_app_id"`
	HostCapabilities []string        `json:"host_capabilities"`
	PolicyEpoch      uint64          `json:"policy_epoch"`
	ActiveScope      *scopeRef       `json:"active_scope,omitempty"`
	Scopes           []hostScopeNode `json:"scopes"`
}

type dispatchedEvent struct {
	Seq     uint64          `json:"seq"`
	Topic   string          `json:"topic"`
	Payload json.RawMessage `json:"payload"`
}

type pluginRuntime struct {
	writerMu  sync.Mutex
	writer    io.Writer
	stderr    io.Writer
	pendingMu sync.Mutex
	pending   map[string]chan rpcEnvelope
	nextID    atomic.Int64
	closed    atomic.Bool

	protocolVersion  string
	locale           string
	pluginID         string
	hostAppID        string
	hostCapabilities []string
	eventsCount      int
}

func newPluginRuntime(writer io.Writer, stderr io.Writer) *pluginRuntime {
	return &pluginRuntime{
		writer:          writer,
		stderr:          stderr,
		pending:         make(map[string]chan rpcEnvelope),
		protocolVersion: rpcProtocolVersionV10,
		locale:          "en",
	}
}

func (rt *pluginRuntime) hasHostCapability(cap string) bool {
	for _, c := range rt.hostCapabilities {
		if c == cap {
			return true
		}
	}
	return false
}

func (rt *pluginRuntime) logDiag(format string, args ...interface{}) {
	_, _ = fmt.Fprintf(rt.stderr, format+"\n", args...)
}

func (rt *pluginRuntime) writeFrame(v interface{}) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxFrameBytes {
		return errFrameTooLarge
	}
	rt.writerMu.Lock()
	defer rt.writerMu.Unlock()
	_, err = rt.writer.Write(payload)
	return err
}

func (rt *pluginRuntime) sendResponse(id json.RawMessage, result interface{}, rpcErr *rpcErrorObject) error {
	resp := rpcEnvelope{
		JSONRPC: jsonrpcVersion,
		ID:      id,
		Error:   rpcErr,
	}
	if rpcErr == nil {
		raw, err := json.Marshal(result)
		if err != nil {
			resp.Error = &rpcErrorObject{Code: errInternal, Message: err.Error()}
		} else {
			resp.Result = raw
		}
	}
	return rt.writeFrame(resp)
}

func normalizeIDKey(raw json.RawMessage) string {
	return strings.TrimSpace(string(raw))
}

func (rt *pluginRuntime) callHost(method string, params interface{}) (json.RawMessage, error) {
	if rt.closed.Load() {
		return nil, errors.New("transport closed")
	}
	idNum := rt.nextID.Add(1)
	rawID, err := json.Marshal(idNum)
	if err != nil {
		return nil, err
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	key := normalizeIDKey(rawID)
	ch := make(chan rpcEnvelope, 1)

	rt.pendingMu.Lock()
	rt.pending[key] = ch
	rt.pendingMu.Unlock()

	req := rpcEnvelope{
		JSONRPC: jsonrpcVersion,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	}
	if err := rt.writeFrame(req); err != nil {
		rt.pendingMu.Lock()
		delete(rt.pending, key)
		rt.pendingMu.Unlock()
		return nil, err
	}

	timer := time.NewTimer(hostCallTimeout)
	defer timer.Stop()

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("transport closed while awaiting host response")
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("host RPC error %d: %s", resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	case <-timer.C:
		rt.pendingMu.Lock()
		delete(rt.pending, key)
		rt.pendingMu.Unlock()
		return nil, errors.New("host RPC call timed out")
	}
}

func (rt *pluginRuntime) closeWaiters() {
	rt.closed.Store(true)
	rt.pendingMu.Lock()
	for k, ch := range rt.pending {
		close(ch)
		delete(rt.pending, k)
	}
	rt.pendingMu.Unlock()
}

// readNDJSONLineBounded reads one line capped at maxFrameBytes, draining oversized lines cleanly.
func readNDJSONLineBounded(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	totalSeen := 0
	oversized := false

	for {
		frag, err := r.ReadSlice('\n')
		totalSeen += len(frag)

		if err == bufio.ErrBufferFull {
			if !oversized {
				if len(buf)+len(frag) > maxFrameBytes {
					oversized = true
					buf = nil
				} else {
					buf = append(buf, frag...)
				}
			}
			continue
		}

		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}

		if !oversized {
			if len(buf)+len(frag) > maxFrameBytes {
				oversized = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}

		if oversized {
			return nil, fmt.Errorf("%w (%d bytes)", errFrameTooLarge, totalSeen)
		}

		if errors.Is(err, io.EOF) && len(buf) == 0 {
			return nil, io.EOF
		}

		line := bytes.TrimRight(buf, "\r\n")
		return line, nil
	}
}

func runPluginLoop(stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	rt := newPluginRuntime(stdout, stderr)
	inbound := make(chan rpcEnvelope, 64)
	readerErrCh := make(chan error, 1)

	go func() {
		defer close(inbound)
		reader := bufio.NewReaderSize(stdin, 64*1024)
		for {
			line, err := readNDJSONLineBounded(reader)
			if err != nil {
				if errors.Is(err, io.EOF) {
					rt.closeWaiters()
					readerErrCh <- nil
					return
				}
				if errors.Is(err, errFrameTooLarge) {
					rt.logDiag("[go-plugin] dropped oversized frame: %v", err)
					continue
				}
				rt.closeWaiters()
				readerErrCh <- err
				return
			}
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}

			var env rpcEnvelope
			if err := json.Unmarshal(line, &env); err != nil {
				rt.logDiag("[go-plugin] parse error (%d): %v", errParse, err)
				continue
			}
			if env.JSONRPC != jsonrpcVersion {
				rt.logDiag("[go-plugin] invalid jsonrpc version (%d)", errInvalidRequest)
				continue
			}

			hasMethod := env.Method != ""
			hasID := len(bytes.TrimSpace(env.ID)) > 0

			if !hasMethod && hasID {
				key := normalizeIDKey(env.ID)
				rt.pendingMu.Lock()
				ch, ok := rt.pending[key]
				if ok {
					delete(rt.pending, key)
				}
				rt.pendingMu.Unlock()
				if ok {
					ch <- env
				}
				continue
			}

			inbound <- env
		}
	}()

	shouldExit := false
	for env := range inbound {
		hasID := len(bytes.TrimSpace(env.ID)) > 0
		if !hasID {
			rt.handleNotification(env)
			continue
		}
		if rt.handleRequest(env) {
			shouldExit = true
			break
		}
	}

	if shouldExit {
		rt.closeWaiters()
		return nil
	}

	return <-readerErrCh
}

func (rt *pluginRuntime) handleNotification(env rpcEnvelope) {
	switch env.Method {
	case "initialized":
		rt.logDiag(
			"[go-plugin] initialized for %s (proto=%s, host=%s, caps=%v, locale=%s)",
			rt.pluginID,
			rt.protocolVersion,
			rt.hostAppID,
			rt.hostCapabilities,
			rt.locale,
		)
	case "event.emit":
		var ev dispatchedEvent
		if err := json.Unmarshal(env.Params, &ev); err == nil {
			rt.eventsCount++
			rt.logDiag("[go-plugin] event seq=%d topic=%s", ev.Seq, ev.Topic)
		}
	case "$/cancelRequest":
		// Nothing long-running is queued asynchronously in this minimal example.
	}
}

func (rt *pluginRuntime) handleRequest(env rpcEnvelope) bool {
	switch env.Method {
	case "initialize":
		var params initializeParams
		if err := json.Unmarshal(env.Params, &params); err != nil {
			_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
				Code:    errInvalidParams,
				Message: fmt.Sprintf("invalid initialize params: %v", err),
			})
			return false
		}
		rt.pluginID = params.PluginID
		if strings.TrimSpace(params.Locale) != "" {
			rt.locale = params.Locale
		}
		switch strings.TrimSpace(params.ProtocolVersion) {
		case rpcProtocolVersionV11:
			rt.protocolVersion = rpcProtocolVersionV11
		default:
			rt.protocolVersion = rpcProtocolVersionV10
		}
		rt.hostAppID = params.HostAppID
		rt.hostCapabilities = append([]string(nil), params.HostCapabilities...)

		res := initializeResult{
			ProtocolVersion: rt.protocolVersion,
			Name:            "Go Context Probe",
			Version:         "0.2.0",
			Capabilities:    params.GrantedCapabilities,
			Policies:        []string{},
		}
		_ = rt.sendResponse(env.ID, res, nil)
		return false

	case "command.execute":
		var params commandExecuteParams
		if err := json.Unmarshal(env.Params, &params); err != nil {
			_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
				Code:    errInvalidParams,
				Message: fmt.Sprintf("invalid command.execute params: %v", err),
			})
			return false
		}
		if params.CommandID != "inspect_context" {
			_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
				Code:    errMethodNotFound,
				Message: fmt.Sprintf("unknown command '%s'", params.CommandID),
			})
			return false
		}

		totalScopes := 0
		protectedScopes := 0
		var hostEpoch uint64
		var activeScope string

		if rt.protocolVersion == rpcProtocolVersionV11 {
			if rawHostSnap, err := rt.callHost("context/get_host_snapshot", map[string]interface{}{}); err == nil {
				var hostSnap hostContextSnapshot
				if err := json.Unmarshal(rawHostSnap, &hostSnap); err == nil {
					hostEpoch = hostSnap.PolicyEpoch
					if hostSnap.HostAppID != "" {
						rt.hostAppID = hostSnap.HostAppID
					}
					if len(hostSnap.HostCapabilities) > 0 {
						rt.hostCapabilities = hostSnap.HostCapabilities
					}
					if hostSnap.ActiveScope != nil {
						activeScope = hostSnap.ActiveScope.Kind + ":" + hostSnap.ActiveScope.ID
					}
					for _, s := range hostSnap.Scopes {
						totalScopes++
						if s.Protection.Protected {
							protectedScopes++
						}
					}
				}
			}
		}

		totalTabs := 0
		protectedTabs := 0
		var protectionEpoch uint64 = hostEpoch

		// Query legacy ContextSnapshotV1 when on v1.0, when host advertises "tab",
		// or when v1.1 host did not populate HostContextSnapshot scopes.
		if rt.protocolVersion == rpcProtocolVersionV10 || rt.hasHostCapability("tab") || totalScopes == 0 {
			rawSnap, err := rt.callHost("context.get_snapshot", map[string]interface{}{})
			if err != nil {
				_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
					Code:    errInternal,
					Message: err.Error(),
				})
				return false
			}

			var snap contextSnapshotV1
			if err := json.Unmarshal(rawSnap, &snap); err != nil {
				_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
					Code:    errInternal,
					Message: fmt.Sprintf("decode snapshot: %v", err),
				})
				return false
			}
			if snap.ProtectionEpoch > 0 || protectionEpoch == 0 {
				protectionEpoch = snap.ProtectionEpoch
			}
			for _, w := range snap.Windows {
				for _, t := range w.Tabs {
					totalTabs++
					if t.Protection.Protected {
						protectedTabs++
					}
				}
			}
		}

		title := "Go Context Probe"
		var body string
		if totalScopes > 0 && !rt.hasHostCapability("tab") {
			body = fmt.Sprintf("Host %s epoch %d: %d/%d scopes protected", rt.hostAppID, protectionEpoch, protectedScopes, totalScopes)
			if strings.EqualFold(rt.locale, "es") {
				title = "Sonda de contexto Go"
				body = fmt.Sprintf("Host %s época %d: %d/%d ámbitos protegidos", rt.hostAppID, protectionEpoch, protectedScopes, totalScopes)
			}
		} else {
			body = fmt.Sprintf("Epoch %d: %d/%d tabs protected", protectionEpoch, protectedTabs, totalTabs)
			if strings.EqualFold(rt.locale, "es") {
				title = "Sonda de contexto Go"
				body = fmt.Sprintf("Época %d: %d/%d pestañas protegidas", protectionEpoch, protectedTabs, totalTabs)
			}
		}

		if _, err := rt.callHost("ui.notify", map[string]interface{}{
			"level": "info",
			"title": title,
			"body":  body,
		}); err != nil {
			rt.logDiag("[go-plugin] ui.notify warning: %v", err)
		}

		_ = rt.sendResponse(env.ID, map[string]interface{}{
			"protocol_version":  rt.protocolVersion,
			"host_app_id":       rt.hostAppID,
			"host_capabilities": rt.hostCapabilities,
			"protection_epoch":  protectionEpoch,
			"active_scope":      activeScope,
			"total_tabs":        totalTabs,
			"protected_tabs":    protectedTabs,
			"total_scopes":      totalScopes,
			"protected_scopes":  protectedScopes,
			"events_observed":   rt.eventsCount,
			"summary":           body,
		}, nil)
		return false

	case "shutdown":
		_ = rt.sendResponse(env.ID, map[string]interface{}{"ok": true}, nil)
		return true

	default:
		_ = rt.sendResponse(env.ID, nil, &rpcErrorObject{
			Code:    errMethodNotFound,
			Message: fmt.Sprintf("unknown method '%s'", env.Method),
		})
		return false
	}
}

func main() {
	if err := runPluginLoop(os.Stdin, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[go-plugin] fatal error: %v\n", err)
		os.Exit(1)
	}
}

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func writeTestFrame(t *testing.T, w io.Writer, v interface{}) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func readTestEnvelope(t *testing.T, r *bufio.Reader) rpcEnvelope {
	t.Helper()
	line, err := readNDJSONLineBounded(r)
	if err != nil {
		t.Fatalf("read line: %v", err)
	}
	var env rpcEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		t.Fatalf("unmarshal %q: %v", string(line), err)
	}
	return env
}

func TestOversizedFrameDrainedAndNextLineReadable(t *testing.T) {
	huge := strings.Repeat("a", maxFrameBytes+64) + "\n" + `{"jsonrpc":"2.0","method":"initialized","params":{}}` + "\n"
	reader := bufio.NewReaderSize(strings.NewReader(huge), 4096)

	_, err := readNDJSONLineBounded(reader)
	if !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("expected errFrameTooLarge, got %v", err)
	}

	line, err := readNDJSONLineBounded(reader)
	if err != nil {
		t.Fatalf("expected valid second frame, got %v", err)
	}
	var env rpcEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		t.Fatalf("unmarshal second frame: %v", err)
	}
	if env.Method != "initialized" {
		t.Fatalf("unexpected method %q", env.Method)
	}
}

func TestGoPluginRPCRoundtrip(t *testing.T) {
	hostToPluginR, hostToPluginW := io.Pipe()
	pluginToHostR, pluginToHostW := io.Pipe()
	var stderrBuf bytes.Buffer

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- runPluginLoop(hostToPluginR, pluginToHostW, &stderrBuf)
		_ = pluginToHostW.Close()
	}()

	hostReader := bufio.NewReader(pluginToHostR)

	// 1. initialize (v1.0)
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocol_version":     "1.0",
			"edda_version":         "0.2.0",
			"plugin_id":            "com.example.edda-go-plugin",
			"granted_capabilities": []string{"context.read", "execution.coverage", "ui.notify", "commands.register"},
			"subscribed_events":    []string{"tab.protection_changed"},
			"settings":             map[string]interface{}{},
			"locale":               "en",
		},
	})
	initResp := readTestEnvelope(t, hostReader)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	var initRes initializeResult
	if err := json.Unmarshal(initResp.Result, &initRes); err != nil {
		t.Fatalf("decode init result: %v", err)
	}
	if initRes.ProtocolVersion != "1.0" || initRes.Name != "Go Context Probe" {
		t.Fatalf("unexpected init result: %+v", initRes)
	}

	// 2. initialized notification
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "initialized",
		"params":  map[string]interface{}{},
	})

	// 3. event.emit
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "event.emit",
		"params": map[string]interface{}{
			"seq":   1,
			"topic": "tab.protection_changed",
			"payload": map[string]interface{}{
				"topic":          "tab.protection_changed",
				"schema_version": 1,
				"window_id":      "win:1",
				"tab_id":         "win:1:tab:1",
			},
		},
	})

	// 4. command.execute -> triggers context.get_snapshot + ui.notify
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "command.execute",
		"params": map[string]interface{}{
			"command_id": "inspect_context",
			"args":       map[string]interface{}{},
		},
	})

	ctxReq := readTestEnvelope(t, hostReader)
	if ctxReq.Method != "context.get_snapshot" {
		t.Fatalf("expected context.get_snapshot, got %q", ctxReq.Method)
	}
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      ctxReq.ID,
		"result": map[string]interface{}{
			"schema_version":   1,
			"protection_epoch": 9,
			"active_window_id": "win:1",
			"active_tab_id":    "win:1:tab:1",
			"active_pane_id":   "win:1:pane:1",
			"windows": []map[string]interface{}{
				{
					"external_id": "win:1",
					"is_focused":  true,
					"tabs": []map[string]interface{}{
						{
							"external_id": "win:1:tab:1",
							"title":       "prod-db",
							"is_active":   true,
							"protection": map[string]interface{}{
								"protected":     true,
								"origin":        "tab_override",
								"override_mode": "protected",
							},
						},
						{
							"external_id": "win:1:tab:2",
							"title":       "notes",
							"is_active":   false,
							"protection": map[string]interface{}{
								"protected":     false,
								"origin":        "none",
								"override_mode": "inherit",
							},
						},
					},
				},
			},
		},
	})

	notifyReq := readTestEnvelope(t, hostReader)
	if notifyReq.Method != "ui.notify" {
		t.Fatalf("expected ui.notify, got %q", notifyReq.Method)
	}
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      notifyReq.ID,
		"result":  map[string]interface{}{"ok": true},
	})

	cmdResp := readTestEnvelope(t, hostReader)
	if cmdResp.Error != nil {
		t.Fatalf("command.execute error: %+v", cmdResp.Error)
	}
	var cmdOut map[string]interface{}
	if err := json.Unmarshal(cmdResp.Result, &cmdOut); err != nil {
		t.Fatalf("decode command output: %v", err)
	}
	if cmdOut["protected_tabs"] != float64(1) || cmdOut["total_tabs"] != float64(2) {
		t.Fatalf("unexpected command output: %+v", cmdOut)
	}

	// 5. shutdown
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "shutdown",
		"params":  map[string]interface{}{},
	})
	shutResp := readTestEnvelope(t, hostReader)
	if shutResp.Error != nil {
		t.Fatalf("shutdown error: %+v", shutResp.Error)
	}

	_ = hostToPluginW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("runPluginLoop returned error: %v", err)
	}
}

func TestGoPluginV11HeadlessCapabilityNegotiation(t *testing.T) {
	hostToPluginR, hostToPluginW := io.Pipe()
	pluginToHostR, pluginToHostW := io.Pipe()
	var stderrBuf bytes.Buffer

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- runPluginLoop(hostToPluginR, pluginToHostW, &stderrBuf)
		_ = pluginToHostW.Close()
	}()

	hostReader := bufio.NewReader(pluginToHostR)

	// 1. initialize (v1.1 headless workspace host without tab/terminal capabilities)
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocol_version":     "1.1",
			"edda_version":         "0.2.0",
			"plugin_id":            "com.example.edda-go-plugin",
			"granted_capabilities": []string{"context.read", "execution.coverage", "ui.notify", "commands.register"},
			"subscribed_events":    []string{"execution.coverage_changed"},
			"settings":             map[string]interface{}{},
			"locale":               "en",
			"host_app_id":          "headless-workspace-host",
			"host_capabilities":    []string{"workspace", "agent", "process"},
		},
	})
	initResp := readTestEnvelope(t, hostReader)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	var initRes initializeResult
	if err := json.Unmarshal(initResp.Result, &initRes); err != nil {
		t.Fatalf("decode init result: %v", err)
	}
	if initRes.ProtocolVersion != "1.1" {
		t.Fatalf("expected protocol 1.1, got %q", initRes.ProtocolVersion)
	}

	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "initialized",
		"params":  map[string]interface{}{},
	})

	// 2. command.execute -> queries context/get_host_snapshot (without touching legacy tabs)
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "command.execute",
		"params": map[string]interface{}{
			"command_id": "inspect_context",
			"args":       map[string]interface{}{},
		},
	})

	hostSnapReq := readTestEnvelope(t, hostReader)
	if hostSnapReq.Method != "context/get_host_snapshot" {
		t.Fatalf("expected context/get_host_snapshot, got %q", hostSnapReq.Method)
	}
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      hostSnapReq.ID,
		"result": map[string]interface{}{
			"schema_version":    1,
			"host_app_id":       "headless-workspace-host",
			"host_capabilities": []string{"workspace", "agent", "process"},
			"policy_epoch":      7,
			"active_scope": map[string]interface{}{
				"kind": "agent",
				"id":   "agent-codex",
			},
			"scopes": []map[string]interface{}{
				{
					"scope":     map[string]interface{}{"kind": "workspace", "id": "ws-prod"},
					"label":     "Prod Space",
					"is_active": true,
					"protection": map[string]interface{}{
						"protected":     true,
						"origin":        "workspace_rule",
						"override_mode": "protected",
					},
				},
				{
					"scope":     map[string]interface{}{"kind": "agent", "id": "agent-codex"},
					"label":     "Codex",
					"is_active": true,
					"protection": map[string]interface{}{
						"protected":     true,
						"origin":        "workspace_rule",
						"override_mode": "protected",
					},
				},
				{
					"scope":     map[string]interface{}{"kind": "process", "id": "4242"},
					"label":     "cargo",
					"is_active": false,
					"protection": map[string]interface{}{
						"protected":     false,
						"origin":        "none",
						"override_mode": "inherit",
					},
				},
			},
		},
	})

	notifyReq := readTestEnvelope(t, hostReader)
	if notifyReq.Method != "ui.notify" {
		t.Fatalf("expected ui.notify, got %q", notifyReq.Method)
	}
	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      notifyReq.ID,
		"result":  map[string]interface{}{"ok": true},
	})

	cmdResp := readTestEnvelope(t, hostReader)
	if cmdResp.Error != nil {
		t.Fatalf("command.execute error: %+v", cmdResp.Error)
	}
	var cmdOut map[string]interface{}
	if err := json.Unmarshal(cmdResp.Result, &cmdOut); err != nil {
		t.Fatalf("decode command output: %v", err)
	}
	if cmdOut["protocol_version"] != "1.1" {
		t.Fatalf("expected protocol_version=1.1, got %v", cmdOut["protocol_version"])
	}
	if cmdOut["host_app_id"] != "headless-workspace-host" {
		t.Fatalf("expected host_app_id=headless-workspace-host, got %v", cmdOut["host_app_id"])
	}
	if cmdOut["total_scopes"] != float64(3) || cmdOut["protected_scopes"] != float64(2) {
		t.Fatalf("unexpected scopes count: %+v", cmdOut)
	}

	writeTestFrame(t, hostToPluginW, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "shutdown",
		"params":  map[string]interface{}{},
	})
	shutResp := readTestEnvelope(t, hostReader)
	if shutResp.Error != nil {
		t.Fatalf("shutdown error: %+v", shutResp.Error)
	}

	_ = hostToPluginW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("runPluginLoop returned error: %v", err)
	}
}

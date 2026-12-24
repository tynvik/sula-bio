package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

const (
	ProtocolVersion = "2024-11-05"
	MaxFrameFull    = 4 << 20
	MaxFrameGuard   = 4096
	MaxGuardID      = 64
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcServerRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcIncomingResponse struct {
	Result json.RawMessage
	Error  *rpcError
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return buf.Bytes()
}

func canonicalIDKey(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return "s:" + s
		}
	}
	return "r:" + string(trimmed)
}

func isIncomingResponse(payload []byte) (json.RawMessage, rpcIncomingResponse, bool) {
	if !json.Valid(payload) {
		return nil, rpcIncomingResponse{}, false
	}
	var env rpcEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, rpcIncomingResponse{}, false
	}
	if env.Method != "" || len(bytes.TrimSpace(env.ID)) == 0 {
		return nil, rpcIncomingResponse{}, false
	}
	if len(bytes.TrimSpace(env.Result)) == 0 && env.Error == nil {
		return nil, rpcIncomingResponse{}, false
	}
	return env.ID, rpcIncomingResponse{Result: env.Result, Error: env.Error}, true
}

// Serve runs the stdio JSON-RPC 2.0 server per SPEC-1.0 §9.1 (strict NDJSON:
// one JSON object per \n-terminated line; Content-Length framing is rejected).
// Guard sessions enforce a 4 KiB frame limit; full/readonly enforce 4 MiB.
// When the client advertises capabilities.roots and WorkspaceLocked is false,
// the server negotiates workspace roots via bidirectional roots/list requests
// and registers per-root handles (@root:<n>) for per-call disambiguation.
func (e *Engine) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	e.WitnessEnabled = true
	defer e.flushMCPWitnesses()

	limit := MaxFrameFull
	if e.Profile() == route.Guard {
		limit = MaxFrameGuard
	}
	initialWorkspace := ""
	if s := e.session(); s != nil {
		initialWorkspace = s.Options().WorkspaceCWD
	}

	var writeMu sync.Mutex
	writeFrame := func(frame []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := out.Write(frame)
		return err
	}
	writeResponse := func(resp rpcResponse) error {
		frame := encode(resp)
		if e.Profile() == route.Guard && len(frame) > MaxFrameGuard {
			frame = encode(rpcResponse{JSONRPC: "2.0", ID: resp.ID, Result: toolError(&bio.Error{Code: "E_BUDGET", Message: "response exceeds the guard frame budget"})})
		}
		return writeFrame(frame)
	}
	writeServerRequest := func(req rpcServerRequest) error {
		return writeFrame(encode(req))
	}

	var (
		pendingMu sync.Mutex
		pending   = map[string]chan rpcIncomingResponse{}
		nextReqID atomic.Int64
	)
	registerPending := func(key string) chan rpcIncomingResponse {
		ch := make(chan rpcIncomingResponse, 1)
		pendingMu.Lock()
		pending[key] = ch
		pendingMu.Unlock()
		return ch
	}
	removePending := func(key string) {
		pendingMu.Lock()
		delete(pending, key)
		pendingMu.Unlock()
	}
	deliverResponse := func(id json.RawMessage, resp rpcIncomingResponse) {
		key := canonicalIDKey(id)
		pendingMu.Lock()
		ch := pending[key]
		pendingMu.Unlock()
		if ch != nil {
			select {
			case ch <- resp:
			default:
			}
		}
	}

	var (
		queueMu     sync.Mutex
		queue       [][]byte
		queueClosed bool
		readErr     error
	)
	wakeCh := make(chan struct{}, 1)
	signalWake := func() {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
	readerDoneCh := make(chan struct{})

	// Dedicated reader goroutine: routes incoming JSON-RPC responses directly
	// to pending server requests without ever blocking on tool dispatch.
	go func() {
		defer close(readerDoneCh)
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			payload, err := readMessage(reader, limit)
			if err != nil {
				queueMu.Lock()
				if !errors.Is(err, io.EOF) {
					readErr = err
				}
				queueClosed = true
				queueMu.Unlock()
				signalWake()
				return
			}
			if len(payload) == 0 {
				continue
			}
			if id, resp, ok := isIncomingResponse(payload); ok {
				deliverResponse(id, resp)
				continue
			}
			queueMu.Lock()
			queue = append(queue, payload)
			queueMu.Unlock()
			signalWake()
		}
	}()

	var (
		rootsMu             sync.Mutex
		applyMu             sync.Mutex
		rootsWG             sync.WaitGroup
		clientSupportsRoots bool
		rootsAttempted      bool
		rootsGen            uint64
		appliedGen          uint64
		rootsDoneCh         chan struct{}
	)
	defer func() {
		cancelServe()
		rootsWG.Wait()
	}()

	applyRoots := func(gen uint64, roots []mcpRoot) {
		applyMu.Lock()
		defer applyMu.Unlock()
		if gen <= appliedGen {
			return
		}
		if err := e.applyClientRoots(roots, initialWorkspace); err == nil {
			appliedGen = gen
		}
	}

	startRootsRefresh := func() {
		if e.WorkspaceLocked {
			return
		}
		rootsMu.Lock()
		rootsAttempted = true
		rootsGen++
		gen := rootsGen
		doneCh := make(chan struct{})
		rootsDoneCh = doneCh
		rootsMu.Unlock()

		id := fmt.Sprintf("sula-bio-roots-%d", nextReqID.Add(1))
		key := "s:" + id
		respCh := registerPending(key)
		if err := writeServerRequest(rpcServerRequest{
			JSONRPC: "2.0",
			ID:      id,
			Method:  "roots/list",
		}); err != nil {
			removePending(key)
			close(doneCh)
			return
		}

		rootsWG.Add(1)
		go func() {
			defer rootsWG.Done()
			defer close(doneCh)
			defer removePending(key)

			timer := time.NewTimer(e.rootsTimeout())
			defer timer.Stop()

			handleResp := func(resp rpcIncomingResponse) {
				if resp.Error != nil || len(bytes.TrimSpace(resp.Result)) == 0 {
					return
				}
				var parsed struct {
					Roots []mcpRoot `json:"roots"`
				}
				if err := json.Unmarshal(resp.Result, &parsed); err != nil {
					return
				}
				applyRoots(gen, parsed.Roots)
			}

			select {
			case resp := <-respCh:
				handleResp(resp)
			case <-timer.C:
				return
			case <-readerDoneCh:
				select {
				case resp := <-respCh:
					handleResp(resp)
				default:
				}
				return
			case <-serveCtx.Done():
				return
			}
		}()
	}

	ensureRootsReady := func() {
		if e.WorkspaceLocked {
			return
		}
		rootsMu.Lock()
		doneCh := rootsDoneCh
		needStart := !rootsAttempted && clientSupportsRoots
		rootsMu.Unlock()
		if needStart {
			startRootsRefresh()
			rootsMu.Lock()
			doneCh = rootsDoneCh
			rootsMu.Unlock()
		}
		if doneCh == nil {
			return
		}
		select {
		case <-doneCh:
		case <-serveCtx.Done():
		}
	}

	popMessage := func() (payload []byte, ok bool, err error) {
		for {
			queueMu.Lock()
			if len(queue) > 0 {
				payload = queue[0]
				queue = queue[1:]
				queueMu.Unlock()
				return payload, true, nil
			}
			if queueClosed {
				err = readErr
				queueMu.Unlock()
				return nil, false, err
			}
			queueMu.Unlock()

			select {
			case <-wakeCh:
			case <-serveCtx.Done():
				return nil, false, serveCtx.Err()
			}
		}
	}

	for {
		if serveCtx.Err() != nil {
			return serveCtx.Err()
		}
		payload, ok, popErr := popMessage()
		if !ok {
			if popErr != nil && !errors.Is(popErr, context.Canceled) && !errors.Is(popErr, context.DeadlineExceeded) {
				_ = writeResponse(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "invalid frame"}})
			}
			return popErr
		}
		if !json.Valid(payload) {
			if err := writeResponse(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}}); err != nil {
				return err
			}
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" || !validID(req.ID) ||
			e.Profile() == route.Guard && len(req.ID) > MaxGuardID {
			if err := writeResponse(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request"}}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 {
			switch req.Method {
			case "notifications/initialized":
				rootsMu.Lock()
				shouldStart := !e.WorkspaceLocked && clientSupportsRoots && !rootsAttempted
				rootsMu.Unlock()
				if shouldStart {
					startRootsRefresh()
				}
			case "notifications/roots/list_changed":
				if !e.WorkspaceLocked {
					startRootsRefresh()
				}
			}
			continue
		}
		switch req.Method {
		case "initialize":
			var initParams struct {
				Capabilities struct {
					Roots *struct {
						ListChanged bool `json:"listChanged"`
					} `json:"roots"`
				} `json:"capabilities"`
			}
			if len(req.Params) > 0 && json.Unmarshal(req.Params, &initParams) == nil && initParams.Capabilities.Roots != nil {
				rootsMu.Lock()
				clientSupportsRoots = true
				rootsMu.Unlock()
			}
		case "tools/call", "resources/list", "resources/read":
			ensureRootsReady()
		}
		if err := writeResponse(e.dispatch(serveCtx, req)); err != nil {
			return err
		}
		if req.Method == "initialize" {
			birthDir := initialWorkspace
			if birthDir == "" {
				if wd, wdErr := os.Getwd(); wdErr == nil {
					birthDir = wd
				}
			}
			e.witnessWorkspaceBirth(birthDir, "mcp.cwd")
		}
	}
}

func validID(id json.RawMessage) bool {
	return len(id) == 0 || id[0] == '"' || string(id) == "null" || id[0] == '-' || id[0] >= '0' && id[0] <= '9'
}

func boundedLine(r *bufio.Reader, limit int) (string, error) {
	var b strings.Builder
	for {
		part, err := r.ReadSlice('\n')
		if b.Len()+len(part) > limit {
			return "", errors.New("frame too large")
		}
		b.Write(part)
		if err != bufio.ErrBufferFull {
			return b.String(), err
		}
	}
}

func readMessage(r *bufio.Reader, limit int) ([]byte, error) {
	for {
		line, err := boundedLine(r, limit)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if err != nil && len(line) == 0 {
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err != nil {
				return nil, err
			}
			continue
		}
		// SPEC-1.0 §9.1: Strict NDJSON framing ONLY; reject HTTP-style Content-Length headers.
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			return nil, errors.New("Content-Length framing is forbidden in Standard 1.0 stdio NDJSON mode")
		}
		if err == io.EOF && !strings.HasSuffix(line, "\n") {
			// Accept a final line without trailing newline only if valid JSON,
			// otherwise reject truncated frames.
			if !json.Valid([]byte(trimmed)) {
				return nil, io.ErrUnexpectedEOF
			}
		}
		return []byte(trimmed), nil
	}
}

func toolError(err error) map[string]any {
	payload := bio.ErrorPayload(err)
	payload.OK = false
	text := string(bytes.TrimSpace(encode(payload)))
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": true}
}

func (e *Engine) dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	ok := func(res any) rpcResponse { return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res} }
	fail := func(code int, msg string, data any) rpcResponse {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: code, Message: msg, Data: data}}
	}
	guard := e.Profile() == route.Guard
	switch req.Method {
	case "initialize":
		proto := ProtocolVersion
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) == nil {
			switch p.ProtocolVersion {
			case "2024-11-05", "2025-03-26", "2025-06-18":
				proto = p.ProtocolVersion
			}
			if p.ClientInfo.Name != "" {
				e.SetWitnessClient(p.ClientInfo.Name)
			}
		}
		caps := map[string]any{"tools": map[string]any{}}
		if !guard {
			caps["resources"] = map[string]any{}
		}
		return ok(map[string]any{"protocolVersion": proto, "capabilities": caps,
			"serverInfo": map[string]any{"name": "sula-bio", "version": e.Version}})
	case "ping":
		return ok(map[string]any{})
	case "prompts/list":
		return ok(map[string]any{"prompts": []any{}})
	case "tools/list":
		return ok(map[string]any{"tools": registryDefinitions(e.Profile())})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" ||
			len(params.Arguments) > 0 && params.Arguments[0] != '{' {
			return fail(-32602, "invalid tool arguments", nil)
		}
		result, err := e.Call(ctx, params.Name, params.Arguments)
		if err != nil {
			return ok(toolError(err))
		}
		var text string
		switch v := result.(type) {
		case []byte:
			text = string(v)
		case string:
			text = v
		case bio.AssociateResult:
			// Eliminate redundant JSON+Markdown double payload on MCP wire.
			v.Text = ""
			text = string(bytes.TrimSpace(encode(v)))
		case bio.WorldSnapshot:
			// Eliminate redundant JSON+Markdown double payload on MCP wire.
			v.Text = ""
			text = string(bytes.TrimSpace(encode(v)))
		case bio.WorldMultiSnapshot:
			// Eliminate redundant JSON+Markdown double payload on MCP wire.
			v.Text = ""
			text = string(bytes.TrimSpace(encode(v)))
		default:
			text = string(bytes.TrimSpace(encode(v)))
		}
		content := []map[string]any{{"type": "text", "text": text}}
		if notice := e.damageNotice(params.Arguments); notice != "" {
			content = append(content, map[string]any{"type": "text", "text": notice})
		}
		return ok(map[string]any{"content": content, "isError": false})
	case "resources/list":
		if guard {
			return fail(-32002, "E_GUARD_FORBIDDEN", map[string]string{"code": "E_GUARD_FORBIDDEN"})
		}
		return ok(map[string]any{"resources": e.resourceList()})
	case "resources/templates/list":
		if guard {
			return fail(-32002, "E_GUARD_FORBIDDEN", map[string]string{"code": "E_GUARD_FORBIDDEN"})
		}
		return ok(map[string]any{"resourceTemplates": resourceTemplates()})
	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return fail(-32602, "invalid params", nil)
		}
		text, mime, err := e.Resource(ctx, params.URI)
		if err != nil {
			payload := bio.ErrorPayload(err)
			return fail(-32002, payload.Code+": "+payload.Message, payload)
		}
		return ok(map[string]any{"contents": []map[string]any{{"uri": params.URI, "mimeType": mime, "text": text}}})
	default:
		return fail(-32601, "method not found: "+req.Method, nil)
	}
}

func (e *Engine) resourceList() []map[string]any {
	list := []map[string]any{
		{"uri": "sula-bio://context", "name": "Authorized entities", "mimeType": "application/json"},
		{"uri": "sula-bio://describe", "name": "Default entity describe", "mimeType": "text/markdown"},
		{"uri": "sula-bio://laws", "name": "Default entity standing laws", "mimeType": "text/markdown"},
		{"uri": "sula-bio://probe", "name": "Host live sample", "mimeType": "application/json"},
	}
	for _, b := range e.session().ListEntities() {
		if !b.Online {
			continue
		}
		list = append(list,
			map[string]any{"uri": "sula-bio://entity/" + b.Handle + "/describe", "name": b.Name + " describe", "mimeType": "text/markdown"},
			map[string]any{"uri": "sula-bio://entity/" + b.Handle + "/world", "name": b.Name + " world", "mimeType": "text/markdown"},
			map[string]any{"uri": "sula-bio://entity/" + b.Handle + "/laws", "name": b.Name + " laws", "mimeType": "text/markdown"},
			map[string]any{"uri": "sula-bio://entity/" + b.Handle + "/sessions", "name": b.Name + " sessions", "mimeType": "application/json"},
		)
	}
	return list
}

func resourceTemplates() []map[string]any {
	md, js := "text/markdown", "application/json"
	var out []map[string]any
	for _, t := range []struct{ path, mime string }{{"describe", md}, {"world", md}, {"live", js}, {"laws", md}, {"laws/{scope}", md}, {"brief", md}, {"topics", md}, {"entries/{id}", md}, {"sessions", js}, {"status", js}} {
		out = append(out, map[string]any{"uriTemplate": "sula-bio://entity/{handle}/" + t.path, "name": t.path, "mimeType": t.mime})
	}
	return out
}

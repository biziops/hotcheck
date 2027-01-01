package native

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

type MCPCall func(context.Context, string, map[string]any) (map[string]any, error)

const pluginURL = "https://tools.service.re8ch.com/tenant-plugin/mcp"
const commerceURL = "https://api.re8ch.com/commerce/v1/catalog/mcp"

type mcpHTTP struct {
	client                       *http.Client
	url, token, session, version string
	id                           int
}

func PublicMCP(ctx context.Context, commerce bool, token string) (MCPCall, func(), error) {
	endpoint := pluginURL
	if commerce {
		endpoint = commerceURL
	}
	if token == "" || strings.ContainsAny(token, " \t\n\r") {
		return nil, nil, errors.New("missing resource token")
	}
	m := &mcpHTTP{client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, url: endpoint, token: token}
	if err := m.open(ctx); err != nil {
		m.close()
		return nil, nil, err
	}
	return m.call, m.close, nil
}

func (m *mcpHTTP) close() {
	if m.session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "DELETE", m.url, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+m.token)
	req.Header.Set("Mcp-Session-Id", m.session)
	req.Header.Set("MCP-Protocol-Version", m.version)
	if resp, e := m.client.Do(req); e == nil {
		resp.Body.Close()
	}

}

func (m *mcpHTTP) open(ctx context.Context) error {
	out, err := m.send(ctx, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "biziops-hotcheck", "version": "1"}})
	if err != nil {
		return err
	}
	m.version, _ = out["protocolVersion"].(string)
	switch m.version {
	case "2025-03-26", "2025-06-18", "2025-11-25":
	default:
		return errors.New("unsupported MCP version")
	}
	_, err = m.send(ctx, "notifications/initialized", map[string]any{})
	return err
}

func (m *mcpHTTP) send(ctx context.Context, method string, params map[string]any) (map[string]any, error) {
	notify := method == "notifications/initialized"
	message := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if !notify {
		m.id++
		message["id"] = m.id
	}
	b, err := json.Marshal(message)
	if err != nil {
		return nil, errors.New("invalid MCP request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.url, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("invalid MCP resource")
	}
	req.Header.Set("Authorization", "Bearer "+m.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if m.session != "" {
		req.Header.Set("Mcp-Session-Id", m.session)
	}
	if m.version != "" {
		req.Header.Set("MCP-Protocol-Version", m.version)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, errors.New("MCP transport failed")
	}
	defer resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if method == "initialize" {
		m.session = sid
	} else if sid != "" && sid != m.session {
		return nil, errors.New("MCP session changed")
	}
	if notify && resp.StatusCode == 202 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("MCP HTTP %d", resp.StatusCode)
	}
	body := io.LimitReader(resp.Body, 4<<20)
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var data []byte
	switch media {
	case "application/json":
		data, err = io.ReadAll(body)
	case "text/event-stream":
		scanner := bufio.NewScanner(body)
		scanner.Buffer(nil, 4<<20)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				data = append(data, strings.TrimPrefix(line, "data:")...)
				data = append(data, '\n')
			}
			if line == "" && len(data) > 0 {
				var msg struct {
					ID     *int
					Method string
				}
				if json.Unmarshal(data, &msg) != nil {
					return nil, errors.New("malformed event")
				}
				if msg.ID != nil {
					break
				}
				if !strings.HasPrefix(msg.Method, "notifications/") {
					return nil, errors.New("unexpected MCP event")
				}
				data = nil
			}
		}
		err = scanner.Err()
	default:
		return nil, errors.New("unexpected MCP response type")
	}
	var reply struct {
		JSONRPC string
		ID      int
		Error   json.RawMessage
		Result  map[string]any
	}
	if err != nil || len(data) >= 4<<20 || json.Unmarshal(data, &reply) != nil || reply.JSONRPC != "2.0" || reply.ID != m.id || reply.Error != nil || reply.Result == nil {
		return nil, errors.New("invalid or failed MCP reply")
	}
	return reply.Result, nil
}

func (m *mcpHTTP) call(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if name == "tools/list" {
		return m.send(ctx, "tools/list", args)
	}
	d, err := m.send(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	if v, ok := d["isError"]; ok && v != false {
		return nil, errors.New("tool rejected request")
	}
	out, _ := d["structuredContent"].(map[string]any)
	if out == nil {
		blocks, _ := d["content"].([]any)
		if len(blocks) == 1 {
			b, _ := blocks[0].(map[string]any)
			s, _ := b["text"].(string)
			if b["type"] != "text" || json.Unmarshal([]byte(s), &out) != nil {
				return nil, errors.New("missing tool result")
			}
		}
	}
	if out == nil || out["error_code"] != nil || out["error"] != nil {
		return nil, errors.New("tool returned failure")
	}
	return out, nil
}

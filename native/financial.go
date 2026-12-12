package native

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	schema "github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// Financial accepts only pre-funded private HOTCHECK wallets. The operator
// closes the book in a finally block even after loss of a mutation response.
type Financial struct {
	Service, Endpoint, Consumer, Provider, Foreign, ConsumerWallet, ProviderWallet, ForeignWallet, Unit, Run string
	Arazzo, OpenAPI, Trace                                                                                   []byte
}

type finObj = map[string]any
type finStep struct {
	ID         string `yaml:"stepId"`
	Op         string `yaml:"operationId"`
	Actor      string `yaml:"x-actor"`
	Replay     string `yaml:"x-replay"`
	Expect     finObj `yaml:"x-expect"`
	Parameters []struct{ Name, In, Value string }
	Body       struct{ Payload finObj }     `yaml:"requestBody"`
	Criteria   []struct{ Condition string } `yaml:"successCriteria"`
	Outputs    map[string]string
}
type finWorkflow struct {
	Arazzo    string
	Info      map[string]string
	Sources   []struct{ Name, Type, URL string } `yaml:"sourceDescriptions"`
	Workflows []struct {
		ID     string `yaml:"workflowId"`
		Inputs finObj
		Steps  []finStep
	}
}
type finTransition struct {
	Op                               string
	Amount, Wallet, Escrow, Supplier int
}
type finRoute struct{ method, path string }

// The signed deployment may select a profile, never invent a cash route or
// replace the ledger mutation sequence. Review profile changes with the code.
var finProfile = map[string]string{
	"billing":   "1da220b8becf242cfe3bd0120dfa04b0cb612dcb0f5bacb38ce16a8b526c861a",
	"bifurcate": "cd1a055cc00127605aebcade20f61b7e0564894a75d0d265bdc1a47020f64c1f",
}
var finRoutes = map[string]finRoute{
	"creditWalletRead":           {"GET", "/v1/credit-ledger/wallets/{id}"},
	"creditWalletReconcile":      {"GET", "/v1/credit-ledger/wallets/{id}/reconciliation"},
	"bifurcateModelRegister":     {"POST", "/v1/bifurcate/models"},
	"bifurcateQuotaCreate":       {"POST", "/v1/bifurcate/quotas"},
	"bifurcateQuotaRead":         {"GET", "/v1/bifurcate/quotas/{id}"},
	"bifurcateQuotaClose":        {"POST", "/v1/bifurcate/quotas/{id}/close"},
	"bifurcateQuotaReconcile":    {"GET", "/v1/bifurcate/quotas/{id}/reconciliation"},
	"bifurcateMeasurementRecord": {"POST", "/v1/bifurcate/measurements"},
	"bifurcateMeasurementSettle": {"POST", "/v1/bifurcate/measurements/{id}/settle"},
	"bifurcateMeasurementRefund": {"POST", "/v1/bifurcate/measurements/{id}/refunds"},
	"bifurcateResourceQuotas":    {"GET", "/v1/bifurcate/resource-quotas"},
	"bifurcateResourceObserve":   {"POST", "/v1/internal/bifurcate/resource-observations"},
}
var finID = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
var finRun = regexp.MustCompile("^[a-f0-9]{32}$")

func finEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !strings.HasSuffix(endpoint, "/")
}
func finClient() *http.Client {
	return &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func FinancialGuard(ctx context.Context, service, endpoint string) error {
	path := map[string]string{"billing": "/v1/credit-ledger/wallets/00000000-0000-4000-8000-000000000000", "bifurcate": "/v1/bifurcate/resource-quotas"}[service]
	if path == "" || !finEndpoint(endpoint) {
		return errors.New("invalid guard target")
	}
	data, err := finCall(ctx, finClient(), "GET", endpoint+path, "", "", nil, 401)
	if err != nil {
		return err
	}
	if data["error"] != "unauthorized" {
		return errors.New("missing unauthenticated rejection")
	}
	return nil
}

func finCall(ctx context.Context, client *http.Client, method, endpoint, token, key string, body []byte, expected int) (finObj, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid endpoint")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("transport failure")
	}
	defer res.Body.Close()
	if res.StatusCode != expected {
		return nil, fmt.Errorf("expected HTTP %d got %d", expected, res.StatusCode)
	}
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return nil, errors.New("content type mismatch")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	var data finObj
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &data) != nil || data == nil {
		return nil, errors.New("invalid API response")
	}
	return data, nil
}

type finOffline struct{}

func (finOffline) Load(string) (any, error) { return nil, errors.New("external schema disabled") }
func finSchema(doc, components finObj) (*schema.Schema, error) {
	if len(doc) == 0 {
		return nil, errors.New("schema missing")
	}
	raw, err := json.Marshal(finObj{"components": components, "allOf": []any{doc}})
	if err != nil {
		return nil, err
	}
	value, err := schema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := schema.NewCompiler()
	c.UseLoader(finOffline{})
	c.AssertFormat()
	const source = "https://contract.invalid/internal"
	if err := c.AddResource(source, value); err != nil {
		return nil, err
	}
	return c.Compile(source)
}
func finAt(obj any, parts ...string) finObj {
	for _, part := range parts {
		m, _ := obj.(finObj)
		obj = m[part]
	}
	m, _ := obj.(finObj)
	return m
}

type finProgram struct {
	steps     []finStep
	vars      map[string]string
	actors    map[string]string
	responses map[string]finObj
	schemas   map[string]*schema.Schema
	endpoint  string
	client    *http.Client
}

func compileFinancial(cfg Financial) (*finProgram, error) {
	if cfg.Unit != "HOTCHECK" || !finID.MatchString(cfg.ConsumerWallet) || !finID.MatchString(cfg.ProviderWallet) || cfg.ConsumerWallet == cfg.ProviderWallet ||
		cfg.Consumer == "" || cfg.Provider == "" || cfg.Foreign == "" || cfg.Consumer == cfg.Provider || cfg.Consumer == cfg.Foreign || cfg.Provider == cfg.Foreign ||
		!finRun.MatchString(cfg.Run) || !finEndpoint(cfg.Endpoint) {
		return nil, errors.New("invalid internal book or actors")
	}
	var d finWorkflow
	decoder := yaml.NewDecoder(bytes.NewReader(cfg.Arazzo))
	decoder.KnownFields(true)
	if fmt.Sprintf("%x", sha256.Sum256(cfg.Arazzo)) != finProfile[cfg.Service] || decoder.Decode(&d) != nil || len(d.Workflows) != 1 || d.Workflows[0].ID != cfg.Service || d.Arazzo != "1.1.0" {
		return nil, errors.New("unapproved financial workflow")
	}
	var api finObj
	if json.Unmarshal(cfg.OpenAPI, &api) != nil || api["openapi"] != "3.1.0" {
		return nil, errors.New("invalid openapi")
	}
	servers, _ := api["servers"].([]any)
	if len(servers) != 1 || finAt(servers[0])["url"] != cfg.Endpoint {
		return nil, errors.New("unapproved financial endpoint")
	}
	var trace struct{ Billing []finTransition }
	expected := []finTransition{{"reserve", 1000, 9000, 1000, 0}, {"capture", 124, 9000, 876, 124}, {"refund", 24, 9024, 876, 100}, {"refund", 100, 9124, 876, 0}, {"release", 876, 10000, 0, 0}}
	if json.Unmarshal(cfg.Trace, &trace) != nil || !reflect.DeepEqual(expected, trace.Billing) {
		return nil, errors.New("unexpected Lean oracle or risk bounds")
	}
	now := time.Now().UTC().Truncate(time.Second)
	quantity := "124"
	if cfg.Service == "bifurcate" {
		quantity = "1234.567890123"
	}
	inputs := map[string]string{
		"consumerWallet": cfg.ConsumerWallet, "providerWallet": cfg.ProviderWallet, "model": "hotcheck-" + cfg.Run,
		"resource": "hotcheck:" + cfg.Run, "quantity": quantity, "start": now.Add(-2 * time.Minute).Format(time.RFC3339),
		"end": now.Add(-time.Second).Format(time.RFC3339), "until": now.Add(time.Hour).Format(time.RFC3339),
		"evidence": fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.Run+":"+quantity))),
	}
	for _, key := range []string{"event", "other", "quotaKey", "partialKey", "fullKey", "denied", "over"} {
		inputs[key] = cfg.Run + ":" + key
	}
	for i, t := range trace.Billing {
		k := []string{"reserve", "capture", "partial", "full", "release"}[i]
		inputs[k+"Amount"] = strconv.Itoa(t.Amount)
		inputs[k+"Wallet"] = strconv.Itoa(t.Wallet)
		inputs[k+"Escrow"] = strconv.Itoa(t.Escrow)
		inputs[k+"Supplier"] = strconv.Itoa(t.Supplier)
	}
	work := d.Workflows[0]
	p := &finProgram{work.Steps, map[string]string{}, map[string]string{"consumer": cfg.Consumer, "provider": cfg.Provider, "foreign": cfg.Foreign}, map[string]finObj{}, map[string]*schema.Schema{}, cfg.Endpoint, finClient()}
	for k := range finAt(work.Inputs, "properties") {
		if inputs[k] == "" {
			return nil, errors.New("missing input")
		}
		p.vars["$inputs."+k] = inputs[k]
	}
	for _, s := range p.steps {
		route, ok := finRoutes[s.Op]
		ids, keys := 0, 0
		for _, param := range s.Parameters {
			switch {
			case param.In == "path" && param.Name == "id":
				ids++
			case param.In == "header" && param.Name == "Idempotency-Key":
				keys++
			default:
				return nil, errors.New("unexpected parameter")
			}
		}
		if ids != strings.Count(route.path, "{id}") || keys > 1 || (keys == 1) != (s.Op == "bifurcateMeasurementRefund" || s.Op == "bifurcateQuotaCreate") {
			return nil, fmt.Errorf("missing or duplicate binding at %s", s.ID)
		}
		op := finAt(api, "paths", route.path, strings.ToLower(route.method))
		if !ok || op["operationId"] != s.Op || len(s.Criteria) != 1 || p.actors[s.Actor] == "" {
			return nil, errors.New("operation mismatch")
		}
		status := strings.TrimPrefix(s.Criteria[0].Condition, "$statusCode == ")
		for key, spec := range map[string]finObj{
			s.Op + ":" + status: finAt(op, "responses", status, "content", "application/json", "schema"),
			s.Op:                finAt(op, "requestBody", "content", "application/json", "schema"),
		} {
			if key == s.Op && s.Body.Payload == nil {
				continue
			}
			if p.schemas[key] == nil {
				sc, err := finSchema(spec, finAt(api, "components"))
				if err != nil {
					return nil, fmt.Errorf("missing or invalid schema %s", key)
				}
				p.schemas[key] = sc
			}
		}
	}
	return p, nil
}

func (p *finProgram) resolve(v any) (any, error) {
	if s, ok := v.(string); ok && strings.HasPrefix(s, "$") {
		value, ok := p.vars[s]
		if !ok {
			return nil, errors.New("unknown input or output")
		}
		return value, nil
	}
	return v, nil
}
func (p *finProgram) evaluate(s finStep, obj finObj) error {
	if s.Replay != "" && !reflect.DeepEqual(p.responses[s.Replay], obj) {
		return errors.New("replay mismatch")
	}
	for key, v := range s.Expect {
		expected, err := p.resolve(v)
		if err != nil {
			return err
		}
		if key == "consumed" {
			// numeric(30,9) may preserve trailing zeros.
			a, _ := obj[key].(string)
			b, _ := expected.(string)
			x, ok := new(big.Rat).SetString(a)
			y, valid := new(big.Rat).SetString(b)
			if !ok || !valid || x.Cmp(y) != 0 {
				return errors.New("usage changed by financial refund")
			}
			continue
		}
		if !reflect.DeepEqual(obj[key], expected) {
			return fmt.Errorf("unexpected %s", key)
		}
	}
	return nil
}

func finInt(obj finObj, key string) (int, error) { s, _ := obj[key].(string); return strconv.Atoi(s) }
func (p *finProgram) execute(ctx context.Context, s finStep) error {
	r := finRoutes[s.Op]
	target := p.endpoint + r.path
	var key string
	for _, param := range s.Parameters {
		val := p.vars[param.Value]
		if param.In == "path" && param.Name == "id" && finID.MatchString(val) {
			target = strings.Replace(target, "{id}", val, 1)
		} else if param.In == "header" && param.Name == "Idempotency-Key" && len(val) >= 8 && len(val) <= 100 {
			key = val
		} else {
			return errors.New("invalid path or idempotency parameter")
		}
	}
	var body []byte
	if s.Body.Payload != nil {
		obj := finObj{}
		for k, v := range s.Body.Payload {
			value, err := p.resolve(v)
			if err != nil {
				return err
			}
			obj[k] = value
		}
		if p.schemas[s.Op].Validate(obj) != nil {
			return errors.New("request schema mismatch")
		}
		body, _ = json.Marshal(obj)
	}
	status := strings.TrimPrefix(s.Criteria[0].Condition, "$statusCode == ")
	code, err := strconv.Atoi(status)
	if err != nil {
		return errors.New("invalid status")
	}
	var data finObj
	for attempt := 0; ; attempt++ {
		data, err = finCall(ctx, p.client, r.method, target, p.actors[s.Actor], key, body, code)
		if err == nil && p.schemas[s.Op+":"+status].Validate(data) != nil {
			return errors.New("response schema mismatch")
		}
		if err == nil {
			err = p.evaluate(s, data)
		}
		// Bound follower lag only for successful reads. Never repeat a mutation
		// after ambiguous transport failures or retry a negative permission check.
		if err == nil {
			break
		}
		if r.method != "GET" || code != 200 || attempt == 3 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * 250 * time.Millisecond):
		}
	}
	for name, expression := range s.Outputs {
		val, _ := data["id"].(string)
		if expression != "$response.body#/id" || !finID.MatchString(val) {
			return errors.New("invalid output")
		}
		p.vars["$steps."+s.ID+".outputs."+name] = val
	}
	if s.ID == "measure" {
		charge, err := finInt(data, "charge_atoms")
		if err != nil || charge != 124 {
			return errors.New("unexpected charge")
		}
		fee, e1 := finInt(data, "platform_atoms")
		provider, e2 := finInt(data, "provider_atoms")
		bps, e3 := finInt(p.responses["reserve"], "fee_basis_points")
		if e1 != nil || e2 != nil || e3 != nil || bps < 0 || bps > 10000 || fee != charge*bps/10000 || fee+provider != charge {
			return errors.New("fee split mismatch")
		}
		// Lean's supplier position includes both the provider and platform.
		// Check each share using the cumulative, rounded refund rule.
		for _, name := range []string{"capture", "partial", "full"} {
			varName := "$inputs." + name + "Supplier"
			total, _ := strconv.Atoi(p.vars[varName])
			returned := (charge - total) * fee / charge
			p.vars[varName] = strconv.Itoa(total - fee + returned)
		}
	}
	p.responses[s.ID] = data
	return nil
}

// RunFinancial returns the number of verified workflow steps. The customer
// operator must also verify the book has no residual position before accepting.
func RunFinancial(ctx context.Context, cfg Financial) (int, error) {
	p, err := compileFinancial(cfg)
	if err != nil {
		return 0, err
	}
	for i, s := range p.steps {
		if err := p.execute(ctx, s); err != nil {
			return i, fmt.Errorf("%s: %w", s.ID, err)
		}
	}
	return len(p.steps), nil
}

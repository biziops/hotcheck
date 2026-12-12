package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectNonAssuranceFunds(t *testing.T) {
	cfg := Financial{Unit: "CREDITS", Service: "billing"}
	if _, err := RunFinancial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "book") {
		t.Fatal("accepted production customer funds")
	}
}

func TestFinancialGuardRedaction(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte("PRIVATE"))
	}))
	defer server.Close()
	_, err := finCall(ctx, server.Client(), "GET", server.URL, "SECRET", "", nil, 401)
	if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("error disclosed or missing")
	}
}
func TestFinancialPhysicalUsageAndReplay(t *testing.T) {
	p := finProgram{vars: map[string]string{"$inputs.quantity": "124"}, responses: map[string]finObj{"previous": {"id": "one"}}}
	s := finStep{Expect: finObj{"consumed": "$inputs.quantity"}}
	if p.evaluate(s, finObj{"consumed": "124.000000000"}) != nil {
		t.Fatal("accepted quantity rejected")
	}
	if p.evaluate(s, finObj{"consumed": "124.000000001"}) == nil {
		t.Fatal("discarded precision")
	}
	if p.evaluate(finStep{Replay: "previous"}, finObj{"id": "two"}) == nil {
		t.Fatal("replay mismatch ignored")
	}
}
func TestInstalledFinancialContracts(t *testing.T) {
	dir := os.Getenv("HOTCHECK_FINANCIAL_FIXTURE")
	if dir == "" {
		t.Skip("set HOTCHECK_FINANCIAL_FIXTURE to an identity-gitops checkout")
	}
	read := func(file string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	services := []string{"billing", "bifurcate"}
	if selected := os.Getenv("HOTCHECK_FINANCIAL_SERVICE"); selected != "" {
		if selected != "billing" && selected != "bifurcate" {
			t.Fatal("unknown service")
		}
		services = []string{selected}
	}
	for _, service := range services {
		cfg := Financial{Service: service, Endpoint: "https://api.re8ch.com/payment", Consumer: "consumer", Provider: "provider", Foreign: "other", ConsumerWallet: "00000000-0000-4000-8000-000000000001", ProviderWallet: "00000000-0000-4000-8000-000000000002", Unit: "HOTCHECK", Run: strings.Repeat("a", 32), Arazzo: read("hotcheck/" + service + ".arazzo.yaml"), OpenAPI: read("api/contracts/bifurcate-credit-ledger.json"), Trace: read("formal/assurance/traces.json")}
		p, err := compileFinancial(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range p.steps {
			if step.Body.Payload != nil {
				payload := finObj{}
				for k, v := range step.Body.Payload {
					resolved, err := p.resolve(v)
					if err != nil {
						t.Fatalf("%s: %s", step.ID, err)
					}
					payload[k] = resolved
				}
				if err := p.schemas[step.Op].Validate(payload); err != nil {
					t.Fatalf("%s: %v", step.ID, err)
				}
			}
			for _, v := range step.Expect {
				if _, err := p.resolve(v); err != nil {
					t.Fatalf("%s expectation: %s", step.ID, err)
				}
			}
			for _, param := range step.Parameters {
				if p.vars[param.Value] == "" {
					t.Fatalf("%s missing parameter", step.ID)
				}
			}
			for k := range step.Outputs {
				p.vars["$steps."+step.ID+".outputs."+k] = cfg.ProviderWallet
			}
		}
		cfg.Arazzo = append(cfg.Arazzo, ' ')
		if _, err := compileFinancial(cfg); err == nil {
			t.Fatal("modified mutation schedule accepted")
		}
	}
}

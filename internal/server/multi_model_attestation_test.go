package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestMultiModelAttestation(t *testing.T) {
	cfg := testConfig()
	cfg.ModelID = "adverserial/cyberseek"
	cfg.AttestedModels = []string{
		"adverserial/cyberseek",
		"adverserial/cyberglm",
		"adverserial/cyberkimi",
	}
	_, ts := newTestServer(t, cfg)
	nonce := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	// 1. Default /attestation returns primary model_id + full attested_models list.
	resp, err := http.Get(ts.URL + "/attestation?nonce=" + nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("default status = %d", resp.StatusCode)
	}
	var body1 struct {
		Evidence struct {
			StateDigest string `json:"attestation_state_digest"`
			Workload    struct {
				ModelID        string   `json:"model_id"`
				AttestedModels []string `json:"attested_models"`
			} `json:"workload"`
		} `json:"evidence"`
		Receipt string `json:"verification_receipt"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body1); err != nil {
		t.Fatal(err)
	}
	if body1.Evidence.Workload.ModelID != "adverserial/cyberseek" || len(body1.Evidence.Workload.AttestedModels) != 3 {
		t.Fatalf("unexpected default workload: %+v", body1.Evidence.Workload)
	}

	// 2. Requesting an attested secondary model (?model=adverserial/cyberglm) succeeds
	//    and keeps the exact same attestation_state_digest for per-request receipt binding.
	resp2, err := http.Get(ts.URL + "/attestation?nonce=" + nonce + "&model=adverserial/cyberglm")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("secondary model status = %d", resp2.StatusCode)
	}
	var body2 struct {
		Evidence struct {
			StateDigest string `json:"attestation_state_digest"`
			Workload    struct {
				ModelID        string   `json:"model_id"`
				AttestedModels []string `json:"attested_models"`
			} `json:"workload"`
		} `json:"evidence"`
		Receipt string `json:"verification_receipt"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&body2); err != nil {
		t.Fatal(err)
	}
	if body2.Evidence.Workload.ModelID != "adverserial/cyberglm" {
		t.Fatalf("expected model_id=adverserial/cyberglm, got %s", body2.Evidence.Workload.ModelID)
	}
	if body2.Evidence.StateDigest != body1.Evidence.StateDigest {
		t.Fatalf("state digest mismatch between primary and secondary model: %s vs %s", body1.Evidence.StateDigest, body2.Evidence.StateDigest)
	}
	// Verify receipt JWT claims carry model_id and attested_models
	parts := strings.Split(body2.Receipt, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed receipt JWT")
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		ModelID        string   `json:"model_id"`
		AttestedModels []string `json:"attested_models"`
	}
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.ModelID != "adverserial/cyberglm" || len(claims.AttestedModels) != 3 {
		t.Fatalf("unexpected receipt claims: %+v", claims)
	}

	// 3. Unattested model must fail closed with 400.
	resp3, err := http.Get(ts.URL + "/attestation?nonce=" + nonce + "&model=evil/unattested")
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unattested model, got %d", resp3.StatusCode)
	}
}

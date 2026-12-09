package oid4ac

// Selective-disclosure structure rules, enforced for OID4Pay mandates
// and for trusted-issuer credentials alike: reserved disclosure claim
// names, digests embedded more than once, and nested or recursive
// disclosure, which is not supported and is refused rather than left
// in place as an unresolved claim.
//
// Every vector is minted here so each case changes exactly one thing
// against a profile-valid payload.

import (
	"encoding/base64"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	structureNonce  = "disclosure-structure-nonce"
	structureIssuer = "https://credentials.payments-issuer.example"
)

type disclosure struct {
	value  string
	digest string
}

func property(t *testing.T, name string, value interface{}) disclosure {
	d, h := makePropertyDisclosure(t, name, value)
	return disclosure{value: d, digest: h}
}

func element(t *testing.T, value interface{}) disclosure {
	d, h := makeArrayElementDisclosure(t, value)
	return disclosure{value: d, digest: h}
}

type structureHarness struct {
	present func(t *testing.T, claims map[string]interface{}, disclosures []disclosure) string
	verify  func(presentation string) (*VerifiedMandate, error)
}

func withKeyBinding(t *testing.T, issuerJWS string, disclosures []disclosure, holder *joseKey, headerJWK bool) string {
	values := make([]string, len(disclosures))
	for i, d := range disclosures {
		values[i] = d.value
	}
	compact := withoutKB(issuerJWS, values)
	var jwk map[string]interface{}
	if headerJWK {
		jwk = publicMembers(holder.publicJWK)
	}
	return compact + signKB(t, compact, holder, jwk, DefaultMerchantAudience, structureNonce)
}

func oid4payStructureHarness(t *testing.T) structureHarness {
	asKey := newMLDSAKey(t, "as-structure-kid")
	holder := newMLDSAKey(t, "holder-structure-kid")
	return structureHarness{
		present: func(t *testing.T, claims map[string]interface{}, disclosures []disclosure) string {
			now := time.Now().Unix()
			payload := map[string]interface{}{
				"vct":             DefaultVCT,
				"iss":             DefaultASIssuer,
				"sub":             "principal-structure",
				"aud":             DefaultMerchantAudience,
				"iat":             now,
				"nbf":             now,
				"exp":             now + 600,
				"mandate_id":      "mandate-structure",
				"agent_client_id": "agent-structure",
				"oid4ac_version":  "1.0",
				"cnf":             map[string]interface{}{"jkt": thumbprintOf(t, holder.publicJWK)},
				"_sd_alg":         "sha-256",
			}
			for k, v := range claims {
				payload[k] = v
			}
			header := map[string]interface{}{"alg": MandateAlg, "typ": MandateTyp, "kid": asKey.kid}
			return withKeyBinding(t, asKey.sign(t, header, payload), disclosures, holder, true)
		},
		verify: func(presentation string) (*VerifiedMandate, error) {
			return VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
				JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
				ExpectedIssuer: DefaultASIssuer,
				ExpectedNonce:  structureNonce,
			})
		},
	}
}

func trustedStructureHarness(t *testing.T) structureHarness {
	issuerKey := newES256Key(t, "issuer-structure-kid")
	holder := newES256Key(t, "holder-structure-kid")
	return structureHarness{
		present: func(t *testing.T, claims map[string]interface{}, disclosures []disclosure) string {
			now := time.Now().Unix()
			payload := map[string]interface{}{
				"iss":     structureIssuer,
				"vct":     "mandate.checkout.1",
				"iat":     now,
				"nbf":     now,
				"exp":     now + 600,
				"cnf":     map[string]interface{}{"jwk": publicMembers(holder.publicJWK)},
				"_sd_alg": "sha-256",
			}
			for k, v := range claims {
				payload[k] = v
			}
			header := map[string]interface{}{"alg": AlgES256, "typ": MandateTypDC, "kid": issuerKey.kid}
			return withKeyBinding(t, issuerKey.sign(t, header, payload), disclosures, holder, false)
		},
		verify: func(presentation string) (*VerifiedMandate, error) {
			return VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
				TrustedIssuers: []TrustedIssuer{{Issuer: structureIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{issuerKey.publicJWK}}}},
				ExpectedNonce:  structureNonce,
			})
		},
	}
}

var structureHarnesses = []struct {
	name string
	make func(t *testing.T) structureHarness
}{
	{"OID4Pay mandate", oid4payStructureHarness},
	{"trusted-issuer credential", trustedStructureHarness},
}

func digests(ds ...disclosure) []interface{} {
	out := make([]interface{}, len(ds))
	for i, d := range ds {
		out[i] = d.digest
	}
	return out
}

func placeholder(d disclosure) map[string]interface{} {
	return map[string]interface{}{ArrayDisclosureDigestKey: d.digest}
}

type structureCase struct {
	title    string
	build    func(t *testing.T) (map[string]interface{}, []disclosure)
	fragment string
}

var rejectedStructureCases = []structureCase{
	{"a disclosure named _sd", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "_sd", []interface{}{"not-a-digest"})
		return map[string]interface{}{"_sd": digests(d)}, []disclosure{d}
	}, `disclosure claim name "_sd" is reserved`},
	{`a disclosure named "..."`, func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "...", "value")
		return map[string]interface{}{"_sd": digests(d)}, []disclosure{d}
	}, `disclosure claim name "..." is reserved`},
	{"a disclosure named like a claim at the _sd level (_sd_alg)", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "_sd_alg", "sha-256")
		return map[string]interface{}{"_sd": digests(d)}, []disclosure{d}
	}, "collides with existing claim _sd_alg"},
	{"a digest listed twice in _sd, nothing disclosed", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "currency", "EUR")
		return map[string]interface{}{"_sd": digests(d, d)}, nil
	}, "appears more than once in the issuer payload"},
	{"a digest listed twice in _sd, disclosed once", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "currency", "EUR")
		return map[string]interface{}{"_sd": digests(d, d)}, []disclosure{d}
	}, "appears more than once in the issuer payload"},
	{"a digest both in _sd and in an array", func(t *testing.T) (map[string]interface{}, []disclosure) {
		e := element(t, map[string]interface{}{"sku": "demo", "qty": 1})
		return map[string]interface{}{"_sd": digests(e), "line_items": []interface{}{placeholder(e)}}, nil
	}, "appears more than once in the issuer payload"},
	{"a digest twice in one array", func(t *testing.T) (map[string]interface{}, []disclosure) {
		e := element(t, map[string]interface{}{"sku": "demo", "qty": 1})
		return map[string]interface{}{"line_items": []interface{}{placeholder(e), placeholder(e)}}, []disclosure{e}
	}, "appears more than once in the issuer payload"},
	{"a nested _sd in an always-disclosed claim, nothing disclosed", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "ip", "203.0.113.7")
		return map[string]interface{}{"consent_evidence": map[string]interface{}{"_sd": digests(d)}}, nil
	}, "nested selective disclosure"},
	{"a nested _sd whose disclosure is presented", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "ip", "203.0.113.7")
		return map[string]interface{}{"consent_evidence": map[string]interface{}{"_sd": digests(d)}}, []disclosure{d}
	}, "nested selective disclosure"},
	{"a nested array element digest", func(t *testing.T) (map[string]interface{}, []disclosure) {
		e := element(t, "tag")
		return map[string]interface{}{"consent_evidence": map[string]interface{}{"tags": []interface{}{placeholder(e)}}}, nil
	}, "nested selective disclosure"},
	{"an _sd inside an array element of a top-level array", func(t *testing.T) (map[string]interface{}, []disclosure) {
		d := property(t, "qty", 1)
		return map[string]interface{}{"line_items": []interface{}{map[string]interface{}{"sku": "demo", "_sd": digests(d)}}}, nil
	}, "nested selective disclosure"},
	{"an _sd inside a disclosed claim value", func(t *testing.T) (map[string]interface{}, []disclosure) {
		inner := property(t, "ip", "203.0.113.7")
		outer := property(t, "consent_evidence", map[string]interface{}{"_sd": digests(inner)})
		return map[string]interface{}{"_sd": digests(outer)}, []disclosure{outer}
	}, "nested selective disclosure"},
	{"an array element disclosure whose value is a digest placeholder", func(t *testing.T) (map[string]interface{}, []disclosure) {
		inner := element(t, "tag")
		outer := element(t, placeholder(inner))
		return map[string]interface{}{"line_items": []interface{}{placeholder(outer)}}, []disclosure{outer}
	}, "nested selective disclosure"},
	{"an array element digest with extra members", func(t *testing.T) (map[string]interface{}, []disclosure) {
		e := element(t, "tag")
		return map[string]interface{}{"line_items": []interface{}{map[string]interface{}{"...": e.digest, "sku": "demo"}}}, nil
	}, "malformed array element digest"},
	{"an _sd that is not an array of digest strings", func(t *testing.T) (map[string]interface{}, []disclosure) {
		return map[string]interface{}{"_sd": "not-an-array"}, nil
	}, "_sd must be an array of digest strings"},
	{"an _sd nested thousands of levels deep (iterative walk)", func(t *testing.T) (map[string]interface{}, []disclosure) {
		var value interface{} = map[string]interface{}{"_sd": []interface{}{"digest"}}
		for i := 0; i < 2000; i++ {
			value = map[string]interface{}{"next": []interface{}{value}}
		}
		return map[string]interface{}{"consent_evidence": value}, nil
	}, "nested selective disclosure"},
}

func TestDisclosureStructure_WellFormedAccepted(t *testing.T) {
	for _, h := range structureHarnesses {
		t.Run(h.name, func(t *testing.T) {
			harness := h.make(t)
			amount := property(t, "amount_minor", 2599)
			currency := property(t, "currency", "EUR")
			merchant := property(t, "merchant", DefaultMerchantAudience)
			item := element(t, map[string]interface{}{"sku": "demo", "qty": 1})
			undisclosed := element(t, map[string]interface{}{"sku": "other", "qty": 2})
			sd := []string{amount.digest, currency.digest, merchant.digest}
			sort.Strings(sd)
			sdList := make([]interface{}, len(sd))
			for i, d := range sd {
				sdList[i] = d
			}
			presentation := harness.present(t, map[string]interface{}{
				"_sd":        sdList,
				"line_items": []interface{}{placeholder(item), placeholder(undisclosed)},
			}, []disclosure{amount, currency, merchant, item})
			res, err := harness.verify(presentation)
			if err != nil {
				t.Fatalf("verify failed: %v", err)
			}
			if res.AmountMinor == nil || *res.AmountMinor != 2599 {
				t.Fatalf("AmountMinor mismatch")
			}
			want := []interface{}{map[string]interface{}{"sku": "demo", "qty": float64(1)}, nil}
			if !reflect.DeepEqual(res.LineItems, want) {
				t.Fatalf("LineItems = %#v", res.LineItems)
			}
		})
	}
}

func TestDisclosureStructure_EllipsisKeyOutsideArrayIsOrdinaryClaim(t *testing.T) {
	for _, h := range structureHarnesses {
		t.Run(h.name, func(t *testing.T) {
			harness := h.make(t)
			presentation := harness.present(t, map[string]interface{}{"note": map[string]interface{}{"...": "literal"}}, nil)
			res, err := harness.verify(presentation)
			if err != nil {
				t.Fatalf("verify failed: %v", err)
			}
			if !reflect.DeepEqual(res.DisclosedClaims["note"], map[string]interface{}{"...": "literal"}) {
				t.Fatalf("note = %#v", res.DisclosedClaims["note"])
			}
		})
	}
}

func TestDisclosureStructure_Rejected(t *testing.T) {
	for _, h := range structureHarnesses {
		for _, tc := range rejectedStructureCases {
			t.Run(h.name+"/"+tc.title, func(t *testing.T) {
				harness := h.make(t)
				claims, disclosures := tc.build(t)
				_, err := harness.verify(harness.present(t, claims, disclosures))
				expectCode(t, err, "invalid_mandate_format", tc.fragment)
			})
		}
	}
}

// JSON nested beyond the decoder limit is a format or signature error,
// never a panic.
func TestDisclosureStructure_JSONBeyondDecoderLimit(t *testing.T) {
	deep := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("[", 100000) + strings.Repeat("]", 100000)))
	for _, h := range structureHarnesses {
		for _, segment := range []string{"header", "payload", "disclosure"} {
			t.Run(h.name+"/"+segment, func(t *testing.T) {
				harness := h.make(t)
				presentation := harness.present(t, map[string]interface{}{}, nil)
				tilde := strings.Index(presentation, "~")
				parts := strings.Split(presentation[:tilde], ".")
				rest := presentation[tilde+1:]
				switch segment {
				case "header":
					parts[0] = deep
				case "payload":
					parts[1] = deep
				default:
					rest = deep + "~" + rest
				}
				_, err := harness.verify(strings.Join(parts, ".") + "~" + rest)
				if err == nil {
					t.Fatalf("expected rejection")
				}
				ve, ok := err.(*VerifyError)
				if !ok || (ve.Code != "invalid_mandate_format" && ve.Code != "invalid_mandate_signature") {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
	}
}

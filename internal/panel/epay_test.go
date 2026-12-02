package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEPayCheckoutUsesChannelMethods(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "epay.db"), AdminPassword: "fixture-password", PublicURL: "https://panel.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	const secret = "fixture-payment-key"
	for _, tc := range []struct {
		name, endpoint, selected, expected string
		configured, advertised             []string
	}{
		{"default", "https://pay.example.test", "", "alipay", nil, []string{"alipay"}},
		{"fixed", "https://pay.example.test/submit.php?type=wxpay", "wxpay", "wxpay", nil, []string{"wxpay"}},
		{"configured", "https://pay.example.test/submit.php?type=qqpay", "wxpay", "wxpay", []string{"alipay", "wxpay"}, []string{"alipay", "wxpay"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := paymentChannel{
				Kind: "epay", Name: tc.name, Enabled: true, Methods: tc.configured,
				gatewaySettings: gatewaySettings{Endpoint: tc.endpoint, Merchant: "1234", Secret: secret},
			}
			tx, err := s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err = savePaymentChannel(tx, &config); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}

			site := httptest.NewRecorder()
			s.site(site, httptest.NewRequest(http.MethodGet, "/api/site", nil))
			var response struct{ PaymentChannels []channelOption }
			if err = json.Unmarshal(site.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(response.PaymentChannels, func(option channelOption) bool { return option.ID == config.ID })
			if i < 0 || !slices.Equal(response.PaymentChannels[i].Methods, tc.advertised) {
				t.Fatalf("advertised methods: %+v", response.PaymentChannels)
			}

			checkout := func(method string) *httptest.ResponseRecorder {
				t.Helper()
				body := `{"amount":1000,"gateway":"` + config.ID + `","channel":"` + method + `"}`
				request := httptest.NewRequest(http.MethodPost, "/api/payment/checkout", strings.NewReader(body))
				w := httptest.NewRecorder()
				s.epayCheckout(w, request, User{ID: 1})
				return w
			}
			if got := checkout("qqpay"); got.Code != http.StatusBadRequest {
				t.Fatalf("unconfigured QQ Wallet: %d %s", got.Code, got.Body)
			}
			got := checkout(tc.selected)
			var destination checkoutDestination
			if got.Code != http.StatusCreated || json.Unmarshal(got.Body.Bytes(), &destination) != nil {
				t.Fatalf("checkout: %d %s", got.Code, got.Body)
			}
			target, err := url.Parse(destination.URL)
			if err != nil {
				t.Fatal(err)
			}
			values := target.Query()
			if values.Get("type") != tc.expected || values.Get("sign") != epayFields(values, secret) {
				t.Fatalf("payment method or signature incorrect: %s", values.Encode())
			}
		})
	}
}

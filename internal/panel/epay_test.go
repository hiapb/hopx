package panel

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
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
			var raw string
			if err := s.db.QueryRow(`SELECT checkout_url FROM orders WHERE id=(SELECT max(id) FROM orders)`).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			target, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			values := target.Query()
			if values.Get("type") != tc.expected || values.Get("sign") != epayFields(values, secret) {
				t.Fatalf("payment method or signature incorrect: %s", values.Encode())
			}
			if values.Get("return_url") != "https://panel.example.test/api/payment/return" ||
				values.Get("notify_url") != "https://panel.example.test/api/payment/channels/"+config.ID ||
				!strings.HasPrefix(destination.URL, "/api/orders/") {
				t.Fatalf("unexpected payment URLs: %s %s", destination.URL, values.Encode())
			}
		})
	}
}

func TestEPayPendingCheckoutUsesPublicCallbackAndPOST(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "epay.db"), AdminPassword: "fixture-password", PublicURL: "http://127.0.0.1:38571"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const secret = "fixture-key"
	const gateway = "https://pay.example.test/submit.php"
	const publicSite = "https://public-panel.example.test"
	config := paymentChannel{Kind: "epay", Name: "legacy fixture", Enabled: true, Callback: publicSite + "/",
		gatewaySettings: gatewaySettings{Endpoint: gateway, Merchant: "1234", Secret: secret}}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := savePaymentChannel(tx, &config); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	initial, err := s.paymentURL(t.Context(), config, "new-order", 1000, "alipay")
	if err != nil {
		t.Fatal(err)
	}
	destination, err := url.Parse(initial.URL)
	if err != nil || destination.Query().Get("return_url") != publicSite+"/api/payment/return" {
		t.Fatalf("new order public return: %s (%v)", initial.URL, err)
	}
	values := destination.Query()
	values.Set("out_trade_no", "old-order")
	values.Set("return_url", "http://127.0.0.1:38571/#/orders")
	values.Set("sign", epayFields(values, secret))
	if _, err := s.db.Exec(`INSERT INTO orders(id,user_id,amount,credit,kind,status,reference,description,checkout_channel,checkout_url)
		VALUES(1,1,1000,0,'epay','pending',?,'fixture','alipay',?)`, config.reference("old-order"), gateway+"?"+values.Encode()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO sessions(token,user_id,expires) VALUES(?,1,unixepoch()+60)`, digest("fixture-session")); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	checkout := func(method string, signedIn bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/orders/1/checkout", nil)
		if signedIn {
			req.AddCookie(&http.Cookie{Name: "hopx_session", Value: "fixture-session"})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	resumed := checkout(http.MethodPost, true)
	var next checkoutDestination
	if resumed.Code != http.StatusOK || json.Unmarshal(resumed.Body.Bytes(), &next) != nil || next.URL != "/api/orders/1/checkout" {
		t.Fatalf("resume: %d %s", resumed.Code, resumed.Body)
	}
	if guest := checkout(http.MethodGet, false); guest.Code != http.StatusUnauthorized {
		t.Fatalf("guest access: %d", guest.Code)
	}
	form := checkout(http.MethodGet, true)
	if form.Code != http.StatusOK || !strings.Contains(form.Body.String(), `action="`+gateway+`" method="post"`) ||
		!strings.Contains(form.Header().Get("Content-Security-Policy"), "form-action https:") {
		t.Fatalf("checkout form: %d %s", form.Code, form.Body)
	}
	posted := make(url.Values)
	for _, field := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(form.Body.String(), -1) {
		posted.Add(html.UnescapeString(field[1]), html.UnescapeString(field[2]))
	}
	if posted.Get("return_url") != publicSite+"/api/payment/return" || posted.Get("notify_url") != publicSite+"/api/payment/channels/"+config.ID ||
		posted.Get("out_trade_no") != "old-order" || posted.Get("money") != "10.00" || posted.Get("type") != "alipay" ||
		posted.Get("sign") != epayFields(posted, secret) || posted.Get("sign") == values.Get("sign") {
		t.Fatalf("resumed payment form: %s", posted.Encode())
	}
	back := httptest.NewRecorder()
	handler.ServeHTTP(back, httptest.NewRequest(http.MethodGet, posted.Get("return_url")+"?trade_status=TRADE_SUCCESS", nil))
	if back.Code != http.StatusSeeOther || back.Header().Get("Location") != "/#/orders" {
		t.Fatalf("payment return: %d %s", back.Code, back.Header().Get("Location"))
	}
}

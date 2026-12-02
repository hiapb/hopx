package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
)

func TestCheckoutExpiryCancellationAndLatePayments(t *testing.T) {
	s, err := Open(Options{Database: filepath.Join(t.TempDir(), "orders.db"), AdminPassword: "fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const key = "fixture-gateway-secret"
	_, err = s.db.Exec(`INSERT INTO users(id,name,password,invite) VALUES (2,'other',X'00','other-invite');
		INSERT INTO settings(key,value) VALUES ('epayPID','merchant'),('epayKey',?1);
		INSERT INTO sessions(token,user_id,expires) VALUES (?2,1,unixepoch()+60),(?3,2,unixepoch()+60);
		INSERT INTO orders(id,user_id,amount,credit,checkout_fee,kind,status,reference,description,created) VALUES
		(1,1,1100,0,100,'epay','pending','epay:old-order','fixture',unixepoch()-?4),
		(2,1,1100,0,100,'epay','pending','epay:cancel-order','fixture',unixepoch()),
		(3,1,1100,0,100,'epay','pending','epay:active-order','fixture',unixepoch());`,
		key, digest("owner-session"), digest("other-session"), checkoutLifetimeSeconds+1)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	request := func(method, path, session string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "hopx_session", Value: session})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s returned %d, wanted %d: %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	assertOrders := func(filter string, count int, firstID int64) {
		t.Helper()
		w := request(http.MethodGet, "/api/orders?status="+filter, "owner-session", http.StatusOK)
		var orders []Order
		if err := json.Unmarshal(w.Body.Bytes(), &orders); err != nil || len(orders) != count ||
			(count > 0 && (orders[0].ID != firstID || orders[0].Status != filter)) {
			t.Fatalf("unexpected %s orders: %s (%v)", filter, w.Body, err)
		}
	}
	assertOrders("expired", 1, 1)
	assertOrders("pending", 2, 3)
	request(http.MethodPost, "/api/orders/1/cancel", "owner-session", http.StatusConflict)
	request(http.MethodPost, "/api/orders/2/cancel", "other-session", http.StatusConflict)
	request(http.MethodPost, "/api/orders/2/cancel", "owner-session", http.StatusNoContent)
	request(http.MethodPost, "/api/orders/2/cancel", "owner-session", http.StatusNoContent)
	assertOrders("cancelled", 1, 2)
	for _, path := range []string{"/api/orders/1/checkout", "/api/orders/2/checkout"} {
		request(http.MethodGet, path, "owner-session", http.StatusNotFound)
		request(http.MethodPost, path, "owner-session", http.StatusNotFound)
	}
	notify := func(ref, amount string, status int) {
		t.Helper()
		form := url.Values{"pid": {"merchant"}, "out_trade_no": {ref}, "money": {amount}, "trade_status": {"TRADE_SUCCESS"}}
		form.Set("sign", epayFields(form, key))
		w := request(http.MethodGet, "/api/payment/epay?"+form.Encode(), "", status)
		if status == http.StatusOK && w.Body.String() != "success" {
			t.Fatalf("unexpected callback receipt: %s", w.Body)
		}
	}
	notify("old-order", "10.99", http.StatusBadRequest)
	assertOrders("expired", 1, 1)
	for _, ref := range []string{"old-order", "cancel-order", "active-order"} {
		notify(ref, "11.00", http.StatusOK)
		notify(ref, "11.00", http.StatusOK)
	}
	assertOrders("payment_review", 2, 2)
	assertOrders("paid", 1, 3)
	assertBalance := func(want int64) {
		t.Helper()
		var balance int64
		if err := s.db.QueryRow(`SELECT balance FROM users WHERE id=1`).Scan(&balance); err != nil || balance != want {
			t.Fatalf("balance is %d, want %d (%v)", balance, want, err)
		}
	}
	assertBalance(1000)
	request(http.MethodPost, "/api/admin/orders/1/settle", "other-session", http.StatusForbidden)
	request(http.MethodPost, "/api/admin/orders/1/settle", "owner-session", http.StatusNoContent)
	request(http.MethodPost, "/api/admin/orders/1/settle", "owner-session", http.StatusNoContent)
	notify("old-order", "11.00", http.StatusOK)
	assertBalance(2000)
}

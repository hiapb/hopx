package panel

import (
	"context"
	"crypto/md5"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

var epaySupportedMethods = []string{"alipay", "wxpay", "qqpay"}

func (c paymentChannel) epayMethods() []string {
	if len(c.Methods) > 0 {
		return c.Methods
	}
	if target, err := gatewayURL(c.Endpoint); err == nil {
		if method := target.Query().Get("type"); method != "" {
			return []string{method}
		}
	}
	return []string{"alipay"}
}

func epayFields(values url.Values, secret string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		if k != "sign" && k != "sign_type" && values.Get(k) != "" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+values.Get(key))
	}
	hash := md5.Sum([]byte(strings.Join(parts, "&") + secret))
	return hex.EncodeToString(hash[:])
}

func cents(raw string) (int64, error) {
	whole, fraction, decimal := strings.Cut(raw, ".")
	if len(whole) < 1 || len(whole) > 10 || (decimal && (len(fraction) < 1 || len(fraction) > 2)) {
		return 0, fmt.Errorf("invalid money")
	}
	if len(fraction) == 0 {
		fraction = "00"
	} else if len(fraction) == 1 {
		fraction += "0"
	}
	w, e := strconv.ParseUint(whole, 10, 64)
	if e != nil {
		return 0, e
	}
	f, e := strconv.ParseUint(fraction, 10, 64)
	if e != nil {
		return 0, e
	}
	return int64(w*100 + f), nil
}

func epaySiteOrigin(value string) string {
	origin := browserOrigin(strings.TrimRight(strings.TrimSpace(value), "/"))
	if origin == nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return ""
		}
	}
	return origin.String()
}

func (s *Server) epayURLs(config paymentChannel) (notifyURL, returnURL string) {
	site := epaySiteOrigin(s.publicURL)
	config.Callback = firstNonempty(epaySiteOrigin(config.Callback), site)
	site = firstNonempty(site, config.Callback)
	if site == "" {
		return "", ""
	}
	return config.callbackURL(site), site + "/api/payment/return"
}

func epayEndpoint(endpoint string) (*url.URL, url.Values, bool, error) {
	target, err := gatewayURL(endpoint)
	if err != nil {
		return nil, nil, false, err
	}
	values := target.Query()
	mapi := strings.HasSuffix(target.Path, "/mapi.php") || values.Get("mapi") == "1"
	values.Del("mapi")
	if mapi && !strings.HasSuffix(target.Path, "/mapi.php") {
		target.Path = strings.TrimSuffix(strings.TrimRight(target.Path, "/"), "/submit.php") + "/mapi.php"
	}
	if !mapi && !strings.HasSuffix(target.Path, "/submit.php") {
		target.Path = strings.TrimRight(target.Path, "/") + "/submit.php"
	}
	target.RawQuery, target.Fragment, target.ForceQuery = "", "", false
	return target, values, mapi, nil
}

func (s *Server) paymentURL(ctx context.Context, config paymentChannel, reference string, amount int64, channel string) (checkoutDestination, error) {
	notifyURL, returnURL := s.epayURLs(config)
	merchant, key := config.Merchant, config.Secret
	target, values, mapi, err := epayEndpoint(config.Endpoint)
	if key == "" || merchant == "" || err != nil {
		return checkoutDestination{}, fmt.Errorf("易支付未配置")
	}
	if returnURL == "" {
		return checkoutDestination{}, fmt.Errorf("请在易支付通道填写公网 HTTPS 回调站点")
	}
	values.Set("pid", merchant)
	if len(config.Methods) == 0 {
		channel = firstNonempty(values.Get("type"), channel)
	}
	values.Set("type", channel)
	if mapi {
		values.Set("device", firstNonempty(values.Get("device"), "pc"))
	}
	values.Set("out_trade_no", reference)
	values.Set("notify_url", notifyURL)
	values.Set("return_url", returnURL)
	values.Set("name", "HopX 余额充值")
	values.Set("money", fmt.Sprintf("%d.%02d", amount/100, amount%100))
	values.Set("sign_type", "MD5")
	values.Set("sign", epayFields(values, key))
	if !mapi {
		target.RawQuery = values.Encode()
		return checkoutDestination{URL: target.String()}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return checkoutDestination{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return checkoutDestination{}, fmt.Errorf("易支付网关连接失败")
	}
	defer resp.Body.Close()
	var result struct {
		Code   json.RawMessage
		URL    string `json:"payurl"`
		QRCode string `json:"qrcode"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&result) != nil || (string(result.Code) != "1" && string(result.Code) != `"1"`) {
		return checkoutDestination{}, fmt.Errorf("易支付网关未接受订单")
	}
	if _, err := gatewayURL(result.URL); err == nil {
		return checkoutDestination{URL: result.URL}, nil
	}
	qr, err := url.Parse(result.QRCode)
	if err == nil && qr.Host != "" && qr.User == nil && len(result.QRCode) <= 1000 &&
		slices.Contains([]string{"https", "weixin", "alipays"}, qr.Scheme) {
		return checkoutDestination{URL: result.QRCode, QR: true}, nil
	}
	return checkoutDestination{}, fmt.Errorf("易支付网关未返回有效的支付地址")
}

func (s *Server) epayCheckout(w http.ResponseWriter, r *http.Request, u User) {
	var input struct {
		Amount  int64
		Channel string
		Gateway string
	}
	if !decode(w, r, &input) {
		return
	}
	minimum, _ := strconv.ParseInt(s.setting("minRecharge", "100"), 10, 64)
	if input.Amount < max(1, minimum) || input.Amount > 100000000 {
		fail(w, 400, "充值金额低于最低限额或超出范围")
		return
	}
	config, err := s.paymentChannel(firstNonempty(input.Gateway, "epay"))
	if err == sql.ErrNoRows {
		fail(w, 400, "支付网关无效")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	kind := config.Kind
	if kind == "epay" {
		methods := config.epayMethods()
		if len(methods) == 1 && input.Channel == "" {
			input.Channel = methods[0]
		}
		if !slices.Contains(methods, input.Channel) {
			fail(w, 400, "此通道未开通所选支付方式")
			return
		}
	}
	if !config.Enabled || !config.ready(s.publicURL) {
		fail(w, 503, "支付网关未启用或未配置")
		return
	}
	if kind == "epay" {
		if _, returnURL := s.epayURLs(config); returnURL == "" {
			fail(w, 503, "请在易支付通道填写公网 HTTPS 回调站点")
			return
		}
	}
	fee := gatewayFee(input.Amount, config.Fee)
	total := input.Amount + fee
	ref := token()
	result, err := s.db.Exec(`INSERT INTO orders(user_id,amount,credit,kind,status,reference,description,checkout_channel,checkout_fee)
		SELECT ?,?,0,?,'pending',?,'钱包充值',?,?
		WHERE ?='' OR EXISTS(SELECT 1 FROM payment_channels WHERE id=? AND config=? AND archived=0)`,
		u.ID, total, kind, config.reference(ref), input.Channel, fee, config.ID, config.ID, config.storedConfig)
	if err != nil {
		dbFailure(w, err)
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		fail(w, 409, "支付通道已更新，请重新选择")
		return
	}
	id, err := result.LastInsertId()
	if err != nil {
		dbFailure(w, err)
		return
	}
	checkout, err := s.createCheckout(r.Context(), config, ref, total, u.ID, input.Channel)
	if err != nil {
		fail(w, 503, err.Error())
		return
	}
	if _, err = s.db.Exec("UPDATE orders SET checkout_url=?,checkout_qr=? WHERE reference=?", checkout.URL, checkout.QR, config.reference(ref)); err != nil {
		dbFailure(w, err)
		return
	}

	respond(w, 201, orderCheckoutDestination(checkout, kind, ref, id))
}

func checkoutReference(reference, kind string) (gateway, ref string) {
	ref = strings.TrimPrefix(reference, kind+":")
	if id, tail, found := strings.Cut(ref, ":"); found {
		return id, tail
	}
	return kind, ref
}

func epaySubmitValues(raw, reference string) (*url.URL, url.Values) {
	target, err := gatewayURL(raw)
	if err != nil || !strings.HasSuffix(target.Path, "/submit.php") {
		return nil, nil
	}
	values := target.Query()
	if values.Get("out_trade_no") != reference || values.Get("sign_type") != "MD5" || values.Get("sign") == "" {
		return nil, nil
	}
	target.RawQuery, target.Fragment, target.ForceQuery = "", "", false
	return target, values
}

func orderCheckoutDestination(next checkoutDestination, kind, reference string, id int64) checkoutDestination {
	if kind == "epay" && !next.QR {
		if target, _ := epaySubmitValues(next.URL, reference); target != nil {
			next.URL = fmt.Sprintf("/api/orders/%d/checkout", id)
		}
	}
	return next
}

func (s *Server) resumeCheckout(w http.ResponseWriter, r *http.Request, u User) {
	var reference, channel, kind string
	var next checkoutDestination
	var amount int64
	err := s.db.QueryRow(`SELECT reference,amount,checkout_channel,kind,checkout_url,checkout_qr FROM orders
		WHERE id=? AND user_id=? AND `+checkoutKindSQL+` AND `+activeCheckoutSQL, pathID(r), u.ID, checkoutLifetimeSeconds).
		Scan(&reference, &amount, &channel, &kind, &next.URL, &next.QR)
	if err == sql.ErrNoRows {
		fail(w, 404, "订单已结束或无法继续支付")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	gateway, ref := checkoutReference(reference, kind)
	if next.URL == "" {
		config, lookupErr := s.paymentChannel(gateway)
		if lookupErr != nil || config.Kind != kind {
			fail(w, 503, "订单支付通道不可用")
			return
		}
		next, err = s.createCheckout(r.Context(), config, ref, amount, u.ID, channel)
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		result, err := s.db.Exec(`UPDATE orders SET checkout_url=?,checkout_qr=? WHERE id=? AND `+activeCheckoutSQL,
			next.URL, next.QR, pathID(r), checkoutLifetimeSeconds)
		if err != nil {
			dbFailure(w, err)
			return
		}
		if count, _ := result.RowsAffected(); count == 0 {
			fail(w, 409, "订单已结束或无法继续支付")
			return
		}
	}

	respond(w, 200, orderCheckoutDestination(next, kind, ref, pathID(r)))
}

var epaySubmitPage = template.Must(template.New("epay-submit").Parse(`<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>前往支付</title>
<form id="checkout" action="{{.Action}}" method="post" accept-charset="UTF-8">
{{range $name, $values := .Values}}{{range $value := $values}}
<input type="hidden" name="{{$name}}" value="{{$value}}">
{{end}}{{end}}
<button type="submit">前往支付</button>
</form>
<script nonce="{{.Nonce}}">HTMLFormElement.prototype.submit.call(document.getElementById('checkout'))</script>
</html>`))

func (s *Server) epaySubmit(w http.ResponseWriter, r *http.Request, u User) {
	var reference, raw string
	err := s.db.QueryRowContext(r.Context(), `SELECT reference,checkout_url FROM orders
		WHERE id=? AND user_id=? AND kind='epay' AND checkout_qr=0 AND `+activeCheckoutSQL,
		pathID(r), u.ID, checkoutLifetimeSeconds).Scan(&reference, &raw)
	if err == sql.ErrNoRows {
		fail(w, 404, "订单已结束或无法继续支付")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	gateway, ref := checkoutReference(reference, "epay")
	target, values := epaySubmitValues(raw, ref)
	if target == nil {
		fail(w, 404, "待支付链接不存在")
		return
	}
	config, err := s.paymentChannel(gateway)
	if err != nil || config.Kind != "epay" || config.Secret == "" {
		fail(w, 503, "订单支付通道不可用")
		return
	}
	expected, _, mapi, err := epayEndpoint(config.Endpoint)
	if err != nil || mapi || expected.String() != target.String() || config.Merchant != values.Get("pid") ||
		subtle.ConstantTimeCompare([]byte(values.Get("sign")), []byte(epayFields(values, config.Secret))) != 1 {
		fail(w, 503, "订单支付配置已变更，请重新发起充值")
		return
	}
	notifyURL, returnURL := s.epayURLs(config)
	if returnURL == "" {
		fail(w, 503, "请在易支付通道填写公网 HTTPS 回调站点")
		return
	}
	values.Set("notify_url", notifyURL)
	values.Set("return_url", returnURL)
	values.Set("sign", epayFields(values, config.Secret))

	nonce := token()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// The payment gateway can redirect the form submission to an HTTPS cashier.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action https:; base-uri 'none'; frame-ancestors 'none'")
	_ = epaySubmitPage.Execute(w, struct {
		Action, Nonce string
		Values        url.Values
	}{target.String(), nonce, values})
}

func settleOrder(tx *sql.Tx, id, user, amount int64) error {
	update, err := tx.Exec("UPDATE orders SET status='paid',credit=?,paid_at=unixepoch() WHERE id=? AND status IN ('pending','payment_review')", amount, id)
	if err != nil {
		return err
	}
	count, err := update.RowsAffected()
	if err != nil || count == 0 {
		return err
	}
	if _, err = tx.Exec("UPDATE users SET balance=balance+? WHERE id=?", amount, user); err != nil {
		return err
	}
	return queueTelegramEvent(tx, "income", "充值到账", fmt.Sprintf("订单 #%d 已入账 ¥%d.%02d。", id, amount/100, amount%100), user)
}

func (s *Server) manualSettle(w http.ResponseWriter, r *http.Request, u User) {
	tx, err := s.db.Begin()
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer tx.Rollback()
	id := pathID(r)
	var user, amount int64
	var status string
	var active bool
	err = tx.QueryRow(`SELECT user_id,amount-checkout_fee,status,(`+activeCheckoutSQL+`) FROM orders WHERE id=? AND `+checkoutKindSQL,
		checkoutLifetimeSeconds, id).Scan(&user, &amount, &status, &active)
	if err == sql.ErrNoRows {
		fail(w, 404, "充值订单不存在")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if status != "paid" && status != "payment_review" && !active {
		fail(w, 409, "订单无法补单")
		return
	}
	if status != "paid" {
		err = settleOrder(tx, id, user, amount)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) epayNotify(w http.ResponseWriter, r *http.Request) {
	channel, _ := s.paymentChannel("epay")
	s.epayNotifyChannel(w, r, channel)
}

func (s *Server) epayNotifyChannel(w http.ResponseWriter, r *http.Request, channel paymentChannel) {
	key, merchant := channel.Secret, channel.Merchant
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil || key == "" || merchant == "" {
		http.Error(w, "invalid callback", 400)
		return
	}
	form := r.Form
	for _, values := range form {
		if len(values) != 1 {
			http.Error(w, "duplicate parameter", 400)
			return
		}
	}
	ref := form.Get("out_trade_no")
	if ref == "" || len(ref) > 128 || strings.Contains(ref, ":") ||
		form.Get("pid") != merchant || form.Get("trade_status") != "TRADE_SUCCESS" ||
		subtle.ConstantTimeCompare([]byte(epayFields(form, key)), []byte(strings.ToLower(form.Get("sign")))) != 1 {
		http.Error(w, "invalid callback", 401)
		return
	}
	amount, e := cents(form.Get("money"))
	if e != nil || amount <= 0 {
		http.Error(w, "invalid amount", 400)
		return
	}
	tx, e := s.db.Begin()
	if e != nil {
		dbFailure(w, e)
		return
	}
	defer tx.Rollback()
	var order, user, expected, fee int64
	var status string
	var active bool
	e = tx.QueryRow(`SELECT id,user_id,amount,checkout_fee,status,(`+activeCheckoutSQL+`) FROM orders WHERE reference=? AND kind='epay'`,
		checkoutLifetimeSeconds, channel.reference(ref)).Scan(&order, &user, &expected, &fee, &status, &active)
	if e == sql.ErrNoRows {
		http.Error(w, "order mismatch", 400)
		return
	}
	if e != nil {
		dbFailure(w, e)
		return
	}
	if amount != expected {
		http.Error(w, "order mismatch", 400)
		return
	}
	e = settleGatewayOrder(tx, order, user, amount-fee, status, active)
	if e == errOrderUnavailable {
		http.Error(w, "order unavailable", 409)
		return
	}
	if e == nil {
		e = tx.Commit()
	}
	if e != nil {
		dbFailure(w, e)
		return
	}
	_, _ = fmt.Fprint(w, "success")
}

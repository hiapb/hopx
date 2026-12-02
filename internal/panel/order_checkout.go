package panel

import (
	"database/sql"
	"errors"
	"net/http"
)

const (
	checkoutLifetimeSeconds = 30 * 60
	checkoutKindSQL         = `kind IN ('epay','epusdt','tokenpay','cryptomus')`
	activeCheckoutSQL       = `status='pending' AND created>unixepoch()-?`
)

var errOrderUnavailable = errors.New("order unavailable")

func (s *Server) cancelCheckout(w http.ResponseWriter, r *http.Request, u User) {
	result, err := s.db.ExecContext(r.Context(), `UPDATE orders SET status='cancelled'
		WHERE id=? AND user_id=? AND `+checkoutKindSQL+` AND (status='cancelled' OR (`+activeCheckoutSQL+`))`,
		pathID(r), u.ID, checkoutLifetimeSeconds)
	if err != nil {
		dbFailure(w, err)
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		dbFailure(w, err)
		return
	}
	if count == 0 {
		fail(w, 409, "订单已结束或无法取消")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func settleGatewayOrder(tx *sql.Tx, id, user, amount int64, status string, active bool) error {
	switch status {
	case "paid", "payment_review":
		return nil
	case "pending":
		if active {
			return settleOrder(tx, id, user, amount)
		}
		fallthrough
	case "cancelled", "expired":
		_, err := tx.Exec(`UPDATE orders SET status='payment_review',archived=0 WHERE id=?`, id)
		return err
	default:
		return errOrderUnavailable
	}
}

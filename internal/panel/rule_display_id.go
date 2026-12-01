package panel

import (
	"database/sql"
	"errors"
	"math/rand/v2"
)

func prepareRuleDisplayIDs(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS rules_display_id ON rules(display_id)`); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT id FROM rules WHERE display_id IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var missing []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		missing = append(missing, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range missing {
		displayID, err := allocateRuleDisplayID(tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE rules SET display_id=? WHERE id=?`, displayID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func allocateRuleDisplayID(tx *sql.Tx) (int64, error) {
	// Walk from a random starting point until we find a free number. Each
	// range is bounded, and a full range falls through to the next length.
	const findFree = `WITH RECURSIVE candidates(number, checked) AS (
		VALUES(?1, 1)
		UNION ALL
		SELECT CASE WHEN number=?3 THEN ?2 ELSE number+1 END, checked+1
		FROM candidates WHERE checked<?3-?2+1
		AND EXISTS(SELECT 1 FROM rules WHERE display_id=number)
	) SELECT number FROM candidates
	WHERE NOT EXISTS(SELECT 1 FROM rules WHERE display_id=number) LIMIT 1`
	for first, end := int64(1000), int64(10000); end <= 1_000_000_000; first, end = end, end*10 {
		start := first + rand.Int64N(end-first)
		var id int64
		err := tx.QueryRow(findFree, start, first, end-1).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return id, err
		}
	}
	return 0, errors.New("规则编号已用完")
}

package panel

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"hopx/internal/wire"
)

type portSpan struct{ first, last int }

func groupPorts(g wire.DeviceGroup) ([]portSpan, error) {
	if g.PortRanges == "" {
		return []portSpan{{g.FirstPort, g.LastPort}}, nil
	}
	parts := strings.Split(strings.ReplaceAll(g.PortRanges, "，", ","), ",")
	if len(parts) > 128 {
		return nil, errors.New("端口池最多支持 128 个端口或范围")
	}
	spans := make([]portSpan, 0, len(parts))
	for _, part := range parts {
		start, stop, pair := strings.Cut(part, "-")
		first, err := strconv.Atoi(strings.TrimSpace(start))
		last := first
		if pair && err == nil {
			last, err = strconv.Atoi(strings.TrimSpace(stop))
		}
		if err != nil || first < 1 || last < first || last > 65535 {
			return nil, errors.New("端口池格式无效，例如 443,10000-65525")
		}
		spans = append(spans, portSpan{first, last})
	}
	slices.SortFunc(spans, func(a, b portSpan) int { return a.first - b.first })
	merged := spans[:0]
	for _, span := range spans {
		if n := len(merged); n > 0 && span.first <= merged[n-1].last+1 {
			merged[n-1].last = max(merged[n-1].last, span.last)
		} else {
			merged = append(merged, span)
		}
	}
	return merged, nil
}

func selectRulePort(tx *sql.Tx, g wire.DeviceGroup, rule *wire.Rule) error {
	spans, err := groupPorts(g)
	if err != nil {
		return err
	}
	if rule.Port != 0 {
		for _, span := range spans {
			if rule.Port >= span.first && rule.Port <= span.last {
				return nil
			}
		}
		return errors.New("端口不在入口设备组可用范围")
	}
	return findRulePort(tx, g, rule, spans, nil)
}

func findRulePort(tx *sql.Tx, g wire.DeviceGroup, rule *wire.Rule, spans []portSpan, excluded []int) error {
	if len(spans) == 0 {
		return errors.New("入口端口池已满")
	}
	blocked, _ := json.Marshal(excluded)
	rows, err := tx.Query(overlappingOverlayEntries+` SELECT port FROM rules
		WHERE entry IN(SELECT id FROM entries) AND id<>?2 AND port BETWEEN ?3 AND ?4
		UNION SELECT value FROM json_each(?5) WHERE type='integer' ORDER BY port`,
		g.ID, rule.ID, spans[0].first, spans[len(spans)-1].last, string(blocked))
	if err != nil {
		return err
	}
	defer rows.Close()
	var available, chosen int
	// Each free port has equal odds, including in pools with unequal ranges.
	// Sample whole free spans without building a list of individual ports.
	sample := func(first, last int) {
		count := last - first + 1
		if count > 0 {
			available += count
			if offset := rand.IntN(available); offset < count {
				chosen = first + offset
			}
		}
	}
	port := max(1, spans[0].first)
	for rows.Next() {
		var used int
		if err := rows.Scan(&used); err != nil {
			return err
		}
		for len(spans) > 0 && used > spans[0].last {
			sample(port, spans[0].last)
			spans = spans[1:]
			if len(spans) > 0 {
				port = spans[0].first
			}
		}
		if len(spans) == 0 {
			break
		}
		if used >= port {
			sample(port, used-1)
			port = used + 1
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, span := range spans {
		sample(max(port, span.first), span.last)
	}
	if chosen == 0 {
		return errors.New("入口端口池已满")
	}
	rule.Port = chosen
	return nil
}

package remote

import (
	"context"
	"encoding/json"
	"time"

	"xraykeeper/internal/model"
)

const (
	allowanceKey       = "traffic_allowance"
	allowanceNoticeKey = "traffic_allowance_notice"
)

// SetAllowance saves the monthly allowance of the server. GB 0 turns it off.
func (s *Store) SetAllowance(ctx context.Context, allowance model.TrafficAllowance) error {
	if err := allowance.Check(); err != nil {
		return err
	}
	raw, err := json.Marshal(allowance)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, allowanceKey, string(raw))
}

// AllowanceStatus sums the traffic of everybody, also of people who were removed, since the start of the
// month. It returns nil when the server has no allowance.
func (s *Store) AllowanceStatus(ctx context.Context, now time.Time) (*model.AllowanceStatus, error) {
	raw, ok, err := s.GetMeta(ctx, allowanceKey)
	if err != nil || !ok {
		return nil, err
	}
	var allowance model.TrafficAllowance
	if err := json.Unmarshal([]byte(raw), &allowance); err != nil {
		return nil, err
	}
	if allowance.GB == 0 {
		return nil, nil
	}
	usage, err := s.ListUsageBetween(ctx, model.MonthStart(allowance.Day, now), now.Add(time.Second))
	if err != nil {
		return nil, err
	}
	var used int64
	for _, bytes := range usage {
		used += bytes
	}
	status := model.NewAllowanceStatus(allowance, used, now)
	return &status, nil
}

// AllowanceNotice is the last notice about the allowance: the month and the percentage.
func (s *Store) AllowanceNotice(ctx context.Context) (string, error) {
	notice, _, err := s.GetMeta(ctx, allowanceNoticeKey)
	return notice, err
}

// SetAllowanceNotice remembers a notice, so that it comes once.
func (s *Store) SetAllowanceNotice(ctx context.Context, notice string) error {
	return s.SetMeta(ctx, allowanceNoticeKey, notice)
}

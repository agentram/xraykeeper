package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	TelegramHost = "api.telegram.org"
	// TelegramSpareIP is an address of the Bot API for servers whose resolver hides it.
	TelegramSpareIP = "149.154.167.220"
	// outsideAnswer is how long Telegram and the address of the signs of life have. It is a guess.
	outsideAnswer = 15 * time.Second
)

var telegramToken = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{20,100}$`)

// CheckToken refuses what cannot be the token of a bot. The error does not repeat it.
func CheckToken(token string) error {
	if !telegramToken.MatchString(token) {
		return errors.New("this is not the token of a Telegram bot; @BotFather shows it as numbers, a colon and letters")
	}
	return nil
}

// TelegramError is a request that Telegram refused.
type TelegramError struct {
	Code       int
	Text       string
	RetryAfter time.Duration
}

func (e *TelegramError) Error() string {
	return fmt.Sprintf("Telegram answered %d: %s", e.Code, e.Text)
}

// ReadTelegram reads an answer of the Bot API. result can be nil.
func ReadTelegram(raw []byte, result any) error {
	var answer struct {
		OK          *bool           `json:"ok"`
		Code        int             `json:"error_code"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.OK == nil {
		return errors.New("the answer did not come from Telegram")
	}
	if !*answer.OK {
		return &TelegramError{Code: answer.Code, Text: answer.Description, RetryAfter: time.Duration(answer.Parameters.RetryAfter) * time.Second}
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(answer.Result, result)
}

// Telegram sends messages with one bot. Its errors never hold the token.
type Telegram struct {
	Token string
	Base  string // https://api.telegram.org but in tests
	HTTP  *http.Client
}

// Send sends a plain text and returns the time of the answer by the clock of Telegram.
func (t Telegram) Send(ctx context.Context, chat, text string, silent bool) (time.Time, error) {
	body, err := json.Marshal(map[string]any{"chat_id": chat, "text": text, "disable_notification": silent, "link_preview_options": map[string]bool{"is_disabled": true}})
	if err != nil {
		return time.Time{}, err
	}
	date, raw, err := outside(ctx, t.HTTP, http.MethodPost, t.Base+"/bot"+t.Token+"/sendMessage", body)
	if err != nil {
		return date, err
	}
	return date, ReadTelegram(raw, nil)
}

// outside makes one request. An error of the client names the address, which is a secret, so only its cause stays.
func outside(ctx context.Context, client *http.Client, method, address string, body []byte) (time.Time, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, outsideAnswer)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return time.Time{}, nil, errors.New("the address is not valid")
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		var where *url.Error
		if errors.As(err, &where) {
			err = where.Err
		}
		return time.Time{}, nil, err
	}
	defer resp.Body.Close()
	date, _ := http.ParseTime(resp.Header.Get("Date"))
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil && method == http.MethodGet && resp.StatusCode >= 400 {
		err = fmt.Errorf("the answer was %d", resp.StatusCode)
	}
	return date, raw, err
}

// OutsideClient is for Telegram and the signs of life: no proxy, no redirects, and the spare address of Telegram.
func OutsideClient() *http.Client {
	dialer := &net.Dialer{Timeout: outsideAnswer / 3}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSHandshakeTimeout: outsideAnswer / 3, DisableKeepAlives: true, ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil && addr == net.JoinHostPort(TelegramHost, "443") {
					if spare, second := dialer.DialContext(ctx, network, net.JoinHostPort(TelegramSpareIP, "443")); second == nil {
						return spare, nil
					}
				}
				return conn, err
			},
		},
	}
}

// CheckHeartbeat refuses an address for signs of life that is not a plain https address.
func CheckHeartbeat(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(address, " \t\r\n") {
		return errors.New("the address for signs of life has to start with https://")
	}
	return nil
}

package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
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
	return t.call(ctx, "sendMessage", plainMessage(chat, text, silent), nil)
}

func plainMessage(chat, text string, silent bool) map[string]any {
	return map[string]any{"chat_id": chat, "text": text, "disable_notification": silent, "link_preview_options": map[string]bool{"is_disabled": true}}
}

// call calls a method of the bot.
func (t Telegram) call(ctx context.Context, method string, request map[string]any, result any) (time.Time, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return time.Time{}, err
	}
	return t.post(ctx, method, "application/json", body, result)
}

func (t Telegram) post(ctx context.Context, method, kind string, body []byte, result any) (time.Time, error) {
	date, raw, err := outside(ctx, t.HTTP, http.MethodPost, t.Base+"/bot"+t.Token+"/"+method, kind, body)
	if err != nil {
		return date, err
	}
	return date, ReadTelegram(raw, result)
}

// bot is the number of the bot, which stays when its token changes.
func (t Telegram) bot() string {
	number, _, _ := strings.Cut(t.Token, ":")
	return number
}

// key is a button below a message.
type key struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

func keyboard(rows [][]key) map[string]any {
	if rows == nil {
		rows = [][]key{}
	}
	return map[string]any{"inline_keyboard": rows}
}

type sentMessage struct {
	ID int64 `json:"message_id"`
}

// sendKeys sends a message with buttons and returns its number.
func (t Telegram) sendKeys(ctx context.Context, chat, text string, rows [][]key, silent bool) (int64, error) {
	request := plainMessage(chat, text, silent)
	request["reply_markup"] = keyboard(rows)
	var sent sentMessage
	_, err := t.call(ctx, "sendMessage", request, &sent)
	return sent.ID, err
}

// edit replaces a message and its buttons. gone says that there is no such message any more.
func (t Telegram) edit(ctx context.Context, chat string, message int64, text string, rows [][]key) (gone bool, err error) {
	request := plainMessage(chat, text, false)
	delete(request, "disable_notification")
	request["message_id"], request["reply_markup"] = message, keyboard(rows)
	_, err = t.call(ctx, "editMessageText", request, nil)
	switch text := refusedText(err); {
	case strings.Contains(text, "message is not modified"):
		return false, nil
	case strings.Contains(text, "message to edit not found"), strings.Contains(text, "message can't be edited"):
		return true, nil
	}
	return false, err
}

// remove deletes a message. One that is gone already, or too old for that, is no error.
func (t Telegram) remove(ctx context.Context, chat string, message int64) error {
	_, err := t.call(ctx, "deleteMessage", map[string]any{"chat_id": chat, "message_id": message}, nil)
	if text := refusedText(err); strings.Contains(text, "message to delete not found") || strings.Contains(text, "message can't be deleted") {
		return nil
	}
	return err
}

// refusedText is the text of a request that Telegram did not like, and empty for every other error.
func refusedText(err error) string {
	var refused *TelegramError
	if errors.As(err, &refused) && refused.Code == http.StatusBadRequest {
		return strings.ToLower(refused.Text)
	}
	return ""
}

// press is somebody who pressed a button.
type press struct {
	ID   string `json:"id"`
	From struct {
		ID int64 `json:"id"`
	} `json:"from"`
	Message struct {
		sentMessage
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
	Data string `json:"data"`
}

// presses returns every press that Telegram still keeps, which is 150 seconds. It confirms nothing (no offset) and
// does not wait, so all servers with this bot see the same ones. Only presses are asked for: messages of strangers
// never get into the queue.
func (t Telegram) presses(ctx context.Context) ([]press, time.Time, error) {
	var updates []struct {
		Press *press `json:"callback_query"`
	}
	date, err := t.call(ctx, "getUpdates", map[string]any{"timeout": 0, "allowed_updates": []string{"callback_query"}}, &updates)
	var out []press
	for _, update := range updates {
		if update.Press != nil {
			out = append(out, *update.Press)
		}
	}
	return out, date, err
}

// answer ends the waiting sign on a button, with a short text or without.
func (t Telegram) answer(ctx context.Context, id, text string) error {
	_, err := t.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text}, nil)
	return err
}

// textPart marks a part of a text; Telegram counts in units of UTF-16.
type textPart struct {
	Type   string `json:"type"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

// copied marks a part of the text that a touch copies.
func copied(text, part string) []textPart {
	before, _, found := strings.Cut(text, part)
	if !found || part == "" {
		return nil
	}
	return []textPart{{Type: "code", Offset: utf16Length(before), Length: utf16Length(part)}}
}

func utf16Length(text string) int { return len(utf16.Encode([]rune(text))) }

// sendMarked sends a text with one part that a touch copies, and returns its number.
func (t Telegram) sendMarked(ctx context.Context, chat, text, part string) (int64, error) {
	request := plainMessage(chat, text, false)
	request["entities"] = copied(text, part)
	var sent sentMessage
	_, err := t.call(ctx, "sendMessage", request, &sent)
	return sent.ID, err
}

// sendPicture sends a PNG with a text below it.
func (t Telegram) sendPicture(ctx context.Context, chat string, png []byte, caption, part string) (int64, error) {
	marks, err := json.Marshal(copied(caption, part))
	if err != nil {
		return 0, err
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	err = errors.Join(form.WriteField("chat_id", chat), form.WriteField("caption", caption))
	if part != "" {
		err = errors.Join(err, form.WriteField("caption_entities", string(marks)))
	}
	file, createErr := form.CreateFormFile("photo", "qr.png")
	if err = errors.Join(err, createErr); err != nil {
		return 0, err
	}
	_, err = file.Write(png)
	if err = errors.Join(err, form.Close()); err != nil {
		return 0, err
	}
	var sent sentMessage
	_, err = t.post(ctx, "sendPhoto", form.FormDataContentType(), body.Bytes(), &sent)
	return sent.ID, err
}

// outside makes one request. An error of the client names the address, which is a secret, so only its cause stays.
func outside(ctx context.Context, client *http.Client, method, address, kind string, body []byte) (time.Time, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, outsideAnswer)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return time.Time{}, nil, errors.New("the address is not valid")
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", kind)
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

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
	"strconv"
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
	return t.editMarked(ctx, chat, message, text, "", rows)
}

// editMarked is edit with one part of the text that a touch copies.
func (t Telegram) editMarked(ctx context.Context, chat string, message int64, text, part string, rows [][]key) (gone bool, err error) {
	request := plainMessage(chat, text, false)
	delete(request, "disable_notification")
	request["message_id"], request["reply_markup"] = message, keyboard(rows)
	if marks := copied(text, part); marks != nil {
		request["entities"] = marks
	}
	_, err = t.call(ctx, "editMessageText", request, nil)
	switch text := refusedText(err); {
	case strings.Contains(text, "message is not modified"):
		return false, nil
	case strings.Contains(text, "message to edit not found"), strings.Contains(text, "message can't be edited"):
		return true, nil
	}
	return false, err
}

// removeOrKeep deletes a message. One that is gone already is no error; stays says that it is too old for that.
func (t Telegram) removeOrKeep(ctx context.Context, chat string, message int64) (stays bool, err error) {
	_, err = t.call(ctx, "deleteMessage", map[string]any{"chat_id": chat, "message_id": message}, nil)
	switch text := refusedText(err); {
	case strings.Contains(text, "message to delete not found"):
		return false, nil
	case strings.Contains(text, "message can't be deleted"):
		return true, nil
	}
	return false, err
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

// inbox is one answer of Telegram: what the bot got and nobody confirmed.
type inbox struct {
	updates []update
	date    time.Time // the clock of Telegram
}

type update struct {
	ID      int64  `json:"update_id"`
	Press   *press `json:"callback_query"`
	Message *struct {
		Date int64 `json:"date"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

// updatesAtMost is for one answer. A message can have some 25 KB and quote another one, so a page of twenty stays far
// below answerAtMost. An answer that is cut off could not be read, and nobody would ever drop its messages.
const (
	updatesAtMost = 20
	answerAtMost  = 8 << 20
)

// pressLives is how long Telegram keeps a press; measured. A message stays for a day.
const pressLives = 150 * time.Second

// inbox asks without waiting, so all servers with this bot see the same updates. An offset drops the ones before it for
// all of them, see done.
func (t Telegram) inbox(ctx context.Context, offset int64) (box inbox, err error) {
	ask := map[string]any{"timeout": 0, "limit": updatesAtMost, "allowed_updates": []string{"callback_query", "message"}}
	if offset > 0 {
		ask["offset"] = offset
	}
	box.date, err = t.call(ctx, "getUpdates", ask, &box.updates)
	return box, err
}

// done returns the offset that drops messages older than a press can be, or 0. Otherwise they stay in front of the
// presses for a day, and a full answer has no place for a new press.
func (b inbox) done() (offset int64) {
	for _, one := range b.updates {
		if one.Message != nil && b.date.Sub(time.Unix(one.Message.Date, 0)) > pressLives {
			offset = one.ID + 1
		}
	}
	if offset > 0 || len(b.updates) < updatesAtMost {
		return offset
	}
	// A full page hides what comes after it. What stands before the first press can go at once.
	for _, one := range b.updates {
		if one.Press != nil {
			return one.ID
		}
	}
	return b.last() + 1
}

func (b inbox) last() int64 { return b.updates[len(b.updates)-1].ID }

// full reports whether the page is full and starts with a press, so that nothing can be dropped yet.
func (b inbox) full() bool {
	return len(b.updates) >= updatesAtMost && b.updates[0].Press != nil
}

// setCommands puts "menu" into the list of commands of this chat.
func (t Telegram) setCommands(ctx context.Context, chat string) error {
	_, err := t.call(ctx, "setMyCommands", map[string]any{
		"commands": []map[string]string{{"command": "menu", "description": "Show the buttons"}},
		"scope":    map[string]string{"type": "chat", "chat_id": chat},
	}, nil)
	return err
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

// sendPicture sends a PNG with a text below it and returns the number of the message.
func (t Telegram) sendPicture(ctx context.Context, chat string, png []byte, caption string) (int64, error) {
	kind, body, err := pictureForm(png, map[string]string{"chat_id": chat, "caption": caption})
	if err != nil {
		return 0, err
	}
	var sent sentMessage
	_, err = t.post(ctx, "sendPhoto", kind, body, &sent)
	return sent.ID, err
}

// editPicture replaces the picture of a message and the text below it, with one part that a touch copies.
func (t Telegram) editPicture(ctx context.Context, chat string, message int64, png []byte, caption, part string) error {
	media := map[string]any{"type": "photo", "media": "attach://photo", "caption": caption}
	if marks := copied(caption, part); marks != nil {
		media["caption_entities"] = marks
	}
	raw, err := json.Marshal(media)
	if err != nil {
		return err
	}
	kind, body, err := pictureForm(png, map[string]string{"chat_id": chat, "message_id": strconv.FormatInt(message, 10), "media": string(raw)})
	if err != nil {
		return err
	}
	_, err = t.post(ctx, "editMessageMedia", kind, body, nil)
	return err
}

// pictureForm makes the body of a request with a PNG, which the fields call attach://photo.
func pictureForm(png []byte, fields map[string]string) (kind string, body []byte, err error) {
	var out bytes.Buffer
	form := multipart.NewWriter(&out)
	for name, value := range fields {
		err = errors.Join(err, form.WriteField(name, value))
	}
	file, createErr := form.CreateFormFile("photo", "qr.png")
	if err = errors.Join(err, createErr); err != nil {
		return "", nil, err
	}
	_, err = file.Write(png)
	err = errors.Join(err, form.Close()) // it writes the end
	return form.FormDataContentType(), out.Bytes(), err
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
	// A new connection costs 10 KB (measured), which is too much for a question every few seconds. Asking twice does no
	// harm, so that request may use an open connection; every other one gets its own.
	if strings.HasSuffix(address, "/getUpdates") {
		req.Header["X-Idempotency-Key"] = nil // net/http may repeat it, and does not send this
	} else {
		req.Close = true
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, answerAtMost))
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
			TLSHandshakeTimeout: outsideAnswer / 3, IdleConnTimeout: 6 * pollEvery, MaxIdleConns: 1, ForceAttemptHTTP2: true,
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

// Package alert sends notifications to the services the administrator chose.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blujay8teen/portcullis/internal/model"
)

// Severity of an alert.
const (
	Info    = "info"
	Warning = "warning"
	Problem = "problem"
)

// Alert is one notification.
type Alert struct {
	Event    string    `json:"event"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Message  string    `json:"message"`
	Time     time.Time `json:"time"`
}

// Result is how the last delivery to a channel went.
type Result struct {
	At    time.Time `json:"at"`
	Error string    `json:"error"`
}

// Sender delivers alerts in the background.
type Sender struct {
	client   *http.Client
	log      *slog.Logger
	channels atomic.Pointer[[]model.Channel]
	queue    chan Alert

	mu      sync.Mutex
	results map[int64]Result
}

// New starts a sender that runs until ctx ends.
func New(ctx context.Context, client *http.Client, log *slog.Logger) *Sender {
	s := &Sender{client: client, log: log, queue: make(chan Alert, 256), results: map[int64]Result{}}
	s.channels.Store(&[]model.Channel{})
	go s.run(ctx)
	return s
}

// Configure replaces the list of channels.
func (s *Sender) Configure(c []model.Channel) { s.channels.Store(&c) }

// Send queues an alert.
func (s *Sender) Send(a Alert) {
	if a.Time.IsZero() {
		a.Time = time.Now().UTC()
	}
	select {
	case s.queue <- a:
	default:
		s.log.Warn("alert dropped because too many are waiting", "title", a.Title)
	}
}

// Results returns the last delivery to each channel.
func (s *Sender) Results() map[int64]Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]Result{}
	for k, v := range s.results {
		out[k] = v
	}
	return out
}

// run sends alerts, holding each event type briefly so that a burst of bans
// arrives as one message instead of a hundred.
func (s *Sender) run(ctx context.Context) {
	pending := map[string][]Alert{}
	last := map[string]time.Time{}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-s.queue:
			pending[a.Event] = append(pending[a.Event], a)
		case now := <-t.C:
			for ev, list := range pending {
				if now.Sub(last[ev]) < 30*time.Second {
					continue
				}
				last[ev] = now
				delete(pending, ev)
				s.deliver(ctx, combine(list))
			}
		}
	}
}

func combine(list []Alert) Alert {
	if len(list) == 1 {
		return list[0]
	}
	out := list[len(list)-1]
	out.Title = fmt.Sprintf("%s (and %d more)", list[0].Title, len(list)-1)
	var lines []string
	for i, a := range list {
		if i == 10 {
			lines = append(lines, fmt.Sprintf("…and %d more", len(list)-10))
			break
		}
		lines = append(lines, a.Title+": "+a.Message)
	}
	out.Message = strings.Join(lines, "\n")
	return out
}

func (s *Sender) deliver(ctx context.Context, a Alert) {
	for _, c := range *s.channels.Load() {
		if !c.Enabled || !slices.Contains(c.Events, a.Event) {
			continue
		}
		var err error
		for try := range 3 {
			if try > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(try*2) * time.Second):
				}
			}
			if err = s.SendTo(ctx, c, a); err == nil {
				break
			}
		}
		r := Result{At: time.Now().UTC()}
		if err != nil {
			r.Error = err.Error()
			s.log.Warn("alert not delivered", "channel", c.Name, "err", err)
		}
		s.mu.Lock()
		s.results[c.ID] = r
		s.mu.Unlock()
	}
}

// SendTo delivers one alert to one channel straight away.
func (s *Sender) SendTo(ctx context.Context, c model.Channel, a Alert) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	header := http.Header{}
	var target string
	var body []byte
	js := func(v any) {
		body, _ = json.Marshal(v)
		header.Set("Content-Type", "application/json")
	}
	switch c.Type {
	case "discord":
		target = c.Config["url"]
		color := map[string]int{Info: 0x3b82f6, Warning: 0xd97706, Problem: 0xdc2626}[a.Severity]
		js(map[string]any{
			"username":         "Portcullis",
			"embeds":           []any{map[string]any{"title": clip(a.Title, 250), "description": clip(a.Message, 3900), "color": color, "timestamp": a.Time.Format(time.RFC3339)}},
			"allowed_mentions": map[string]any{"parse": []string{}}, // log text must not be able to ping people
		})
	case "ntfy":
		target = c.Config["url"]
		body = []byte(clip(a.Message, 3900))
		header.Set("Title", asciiHeader(a.Title))
		header.Set("Priority", map[string]string{Info: "default", Warning: "default", Problem: "high"}[a.Severity])
		if t := c.Config["token"]; t != "" {
			header.Set("Authorization", "Bearer "+t)
		}
	case "gotify":
		target = strings.TrimRight(c.Config["url"], "/") + "/message"
		header.Set("X-Gotify-Key", c.Config["token"])
		js(map[string]any{"title": a.Title, "message": a.Message, "priority": map[string]int{Info: 3, Warning: 5, Problem: 8}[a.Severity]})
	case "telegram":
		target = "https://api.telegram.org/bot" + url.PathEscape(c.Config["token"]) + "/sendMessage"
		js(map[string]any{"chat_id": c.Config["chat_id"], "text": clip(a.Title+"\n\n"+a.Message, 4000), "disable_web_page_preview": true})
	case "webhook":
		target = c.Config["url"]
		js(a)
		if t := c.Config["token"]; t != "" {
			header.Set("Authorization", "Bearer "+t)
		}
	default:
		return fmt.Errorf("unknown channel type %q", c.Type)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header = header
	res, err := s.client.Do(req)
	if err != nil {
		// The error text would include the URL, which can hold a token.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("can't reach the service: %w", err)
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 200))
	if res.StatusCode >= 300 {
		return fmt.Errorf("the service answered %s %s", res.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func asciiHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
}

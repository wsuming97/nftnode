package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"nftables-forward/web/internal/config"
)

// Telegram provides bounded async alert delivery + synchronous test send using HTML parse mode
// (preventing legacy Markdown 400 parse errors on underscores in rule notes).
type Telegram struct {
	cfgFn   func() config.TelegramConfig
	client  *http.Client
	apiBase string
	queue   chan string
}

func NewTelegram(cfgFn func() config.TelegramConfig, client *http.Client) *Telegram {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &Telegram{
		cfgFn:   cfgFn,
		client:  client,
		apiBase: "https://api.telegram.org",
		queue:   make(chan string, 64),
	}
}

func (t *Telegram) SetAPIBase(base string) {
	t.apiBase = strings.TrimRight(base, "/")
}

// Start runs the bounded single-worker delivery loop with basic 1 msg/sec pacing.
func (t *Telegram) Start(ctx context.Context) {
	go func() {
		var lastSent time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-t.queue:
				if wait := time.Second - time.Since(lastSent); wait > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(wait):
					}
				}
				if err := t.SendSync(ctx, msg); err != nil {
					log.Printf("[TG Bot] 推送失败: %v", err)
				}
				lastSent = time.Now()
			}
		}
	}()
}

// Enqueue schedules an HTML-formatted message for asynchronous delivery without spawning unbounded goroutines.
func (t *Telegram) Enqueue(htmlText string) {
	tg := t.cfgFn()
	if !tg.Enabled || tg.BotToken == "" || tg.ChatID == "" {
		return
	}
	select {
	case t.queue <- htmlText:
	default:
		log.Printf("[TG Bot] 告警队列已满，丢弃一条消息")
	}
}

// SendSync delivers a message synchronously, checks Telegram HTTP status, and drains the response body.
func (t *Telegram) SendSync(ctx context.Context, htmlText string) error {
	tg := t.cfgFn()
	if !tg.Enabled {
		return fmt.Errorf("Telegram 推送未启用")
	}
	if tg.BotToken == "" || tg.ChatID == "" {
		return fmt.Errorf("未配置 Bot Token 或 Chat ID")
	}

	apiURL := fmt.Sprintf("%s/bot%s/sendMessage", t.apiBase, tg.BotToken)
	payload := map[string]string{
		"chat_id":    tg.ChatID,
		"text":       htmlText,
		"parse_mode": "HTML",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Telegram API 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// Escape safely escapes user-controlled text for Telegram HTML parse mode.
func Escape(s string) string {
	return html.EscapeString(s)
}

// FormatQuotaAlert builds an HTML-safe quota alert message.
func FormatQuotaAlert(lines []string) string {
	escaped := make([]string, len(lines))
	for i, l := range lines {
		escaped[i] = html.EscapeString(l)
	}
	return fmt.Sprintf("<b>流量配额告警</b>\n\n以下 %d 条规则已达配额并自动封停：\n\n%s",
		len(lines), strings.Join(escaped, "\n"))
}

// StartDailyReport runs the daily summary scheduler until ctx is cancelled.
func (t *Telegram) StartDailyReport(
	ctx context.Context,
	nftStats func() (total, active, suspended int, totalUsed uint64),
	realmCount func() int,
	gfwBlocked func() bool,
) {
	go func() {
		lastPushedDate := ""
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tg := t.cfgFn()
				if !tg.Enabled || !tg.DailyReport || tg.BotToken == "" || tg.ChatID == "" {
					continue
				}
				targetTime := tg.ReportTime
				if targetTime == "" {
					targetTime = "08:00"
				}
				target, err := time.Parse("15:04", targetTime)
				if err != nil {
					continue
				}
				now := time.Now()
				currentDate := now.Format("2006-01-02")
				if lastPushedDate == currentDate {
					continue
				}
				todayTarget := time.Date(now.Year(), now.Month(), now.Day(),
					target.Hour(), target.Minute(), 0, 0, now.Location())
				if now.Before(todayTarget) {
					continue
				}
				if now.Sub(todayTarget) > 6*time.Hour {
					lastPushedDate = currentDate
					continue
				}
				lastPushedDate = currentDate

				totalRules, activeCount, suspended, totalUsed := nftStats()
				rc := realmCount()
				statusLine := "系统运行正常"
				if gfwBlocked() {
					statusLine = "⚠️ 当前检测到 IP 可能被墙"
				}
				usedGB := float64(totalUsed) / (1024 * 1024 * 1024)
				msg := fmt.Sprintf(
					"📊 <b>Forward Pro 每日流量报告</b>\n\n"+
						"📅 日期: %s\n"+
						"⚡ nftables 规则: %d 条（活跃 %d / 封停 %d）\n"+
						"🔮 Realm 规则: %d 条\n"+
						"📈 总已用流量: %.2f GB\n\n%s",
					html.EscapeString(currentDate), totalRules, activeCount, suspended, rc, usedGB, statusLine)
				t.Enqueue(msg)
			}
		}
	}()
}

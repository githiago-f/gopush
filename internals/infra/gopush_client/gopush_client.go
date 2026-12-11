package gopushclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	BaseURL    string
	DeviceID   string
	PrivateKey ed25519.PrivateKey
	HTTP       *http.Client
}

func New(baseURL, deviceID string, privateKey ed25519.PrivateKey) *Client {
	return &Client{BaseURL: baseURL, DeviceID: deviceID, PrivateKey: privateKey, HTTP: &http.Client{Timeout: 15 * time.Second}}
}
func (c *Client) signedRequest(method, path string, raw []byte) (*http.Request, error) {
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/") + "/api" + path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, u.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if len(c.PrivateKey) == ed25519.PrivateKeySize {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := make([]byte, 18)
		if _, err = rand.Read(nonce); err != nil {
			return nil, err
		}
		canonical := method + "\n" + u.EscapedPath() + "\n" + ts + "\n" + base64.RawURLEncoding.EncodeToString(nonce) + "\n" + string(raw)
		req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(c.PrivateKey, []byte(canonical))))
		req.Header.Set("X-Signature-Timestamp", ts)
		req.Header.Set("X-Signature-Nonce", base64.RawURLEncoding.EncodeToString(nonce))
		if c.DeviceID != "" {
			req.Header.Set("X-Device-ID", c.DeviceID)
		}
	}
	return req, nil
}

func (c *Client) request(method, path string, body any, out any) error {
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := c.signedRequest(method, path, raw)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("server returned %s: %s", resp.Status, string(data))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type Topic struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type Invite struct {
	AccessCode string    `json:"access_code"`
	ExpiresAt  time.Time `json:"expires_at"`
}
type Device struct {
	ID        string `json:"id"`
	TopicID   string `json:"topic_id"`
	PublicKey string `json:"public_key"`
}
type Notification struct {
	ID             string    `json:"id"`
	TopicID        string    `json:"topic_id"`
	SenderDeviceID string    `json:"sender_device_id"`
	Ciphertext     string    `json:"ciphertext"`
	CreatedAt      time.Time `json:"created_at"`
	Sequence       int64     `json:"-"`
}

func (c *Client) CreateTopic(id, pub string) (Topic, error) {
	var out Topic
	err := c.request("POST", "/topics", map[string]string{"id": id, "owner_public_key": pub}, &out)
	return out, err
}
func (c *Client) CreateInvite(topicID string) (Invite, error) {
	var out Invite
	err := c.request("POST", "/topics/"+url.PathEscape(topicID)+"/invites", nil, &out)
	return out, err
}
func (c *Client) JoinTopic(topicID, code, pub string) (Device, error) {
	var out Device
	err := c.request("POST", "/topics/"+url.PathEscape(topicID)+"/devices", map[string]string{"access_code": code, "public_key": pub}, &out)
	return out, err
}
func (c *Client) Publish(topicID, ciphertext string) error {
	return c.request("POST", "/topics/"+url.PathEscape(topicID)+"/notifications", map[string]string{"ciphertext": ciphertext}, nil)
}
func (c *Client) StreamNotifications(ctx context.Context, topicID string, after int64, consume func(Notification) error) error {
	path := "/topics/" + url.PathEscape(topicID) + "/events"
	req, err := c.signedRequest("GET", path, nil)
	if err != nil {
		return err
	}
	req = req.WithContext(ctx)
	if after > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(after, 10))
	}
	streamClient := *c.HTTP
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("server returned %s: %s", resp.Status, string(body))
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var sequence int64
	var data strings.Builder
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if data.Len() > 0 {
				var n Notification
				if err := json.Unmarshal([]byte(strings.TrimSuffix(data.String(), "\n")), &n); err != nil {
					return err
				}
				n.Sequence = sequence
				if err := consume(n); err != nil {
					return err
				}
			}
			sequence = 0
			data.Reset()
			continue
		}
		if strings.HasPrefix(line, "id: ") {
			sequence, _ = strconv.ParseInt(strings.TrimPrefix(line, "id: "), 10, 64)
		}
		if strings.HasPrefix(line, "data: ") {
			data.WriteString(strings.TrimPrefix(line, "data: "))
			data.WriteByte('\n')
		}
	}
	return scanner.Err()
}

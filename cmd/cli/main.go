package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	client "github.com/githiago-f/gopush/internals/infra/gopush_client"
	"github.com/githiago-f/gopush/internals/utilz"
	"github.com/spf13/cobra"
)

var apiURL, keysDir string

type identity struct {
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	DeviceID     string `json:"device_id"`
	GroupKey     string `json:"group_key"`
	LastSequence int64  `json:"last_sequence"`
}

func statePath(topic string) string { return filepath.Join(keysDir, "topics", topic+".json") }
func load(topic string) (identity, error) {
	var i identity
	b, e := os.ReadFile(statePath(topic))
	if e != nil {
		return i, e
	}
	e = json.Unmarshal(b, &i)
	return i, e
}
func save(topic string, i identity) error {
	b, e := json.MarshalIndent(i, "", "  ")
	if e != nil {
		return e
	}
	p := statePath(topic)
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	return os.WriteFile(p, b, 0600)
}
func keypair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, pub, err
}
func makeClient(i identity) *client.Client {
	p, _ := base64.StdEncoding.DecodeString(i.PrivateKey)
	return client.New(apiURL, i.DeviceID, ed25519.PrivateKey(p))
}
func main() {
	root := &cobra.Command{Use: "gopush", Short: "End-to-end encrypted notification topics"}
	root.PersistentFlags().StringVar(&apiURL, "server", "http://localhost:8080", "GoPush server URL")
	root.PersistentFlags().StringVar(&keysDir, "keys-path", filepath.Join(os.Getenv("HOME"), ".gopush"), "Local key and topic state directory")
	create := &cobra.Command{Use: "create TOPIC_ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		priv, pub, e := keypair()
		if e != nil {
			return e
		}
		i := identity{PrivateKey: base64.StdEncoding.EncodeToString(priv), PublicKey: base64.StdEncoding.EncodeToString(pub)}
		t, e := makeClient(i).CreateTopic(args[0], i.PublicKey)
		if e != nil {
			return e
		}
		i.DeviceID = t.DeviceID
		i.GroupKey = base64.RawURLEncoding.EncodeToString(randomKey())
		if e = save(args[0], i); e != nil {
			return e
		}
		fmt.Printf("Created %s\nTopic key (share securely with invited devices): %s\n", t.ID, i.GroupKey)
		return nil
	}}
	invite := &cobra.Command{Use: "invite TOPIC_ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		i, e := load(args[0])
		if e != nil {
			return e
		}
		out, e := makeClient(i).CreateInvite(args[0])
		if e != nil {
			return e
		}
		if link, _ := cmd.Flags().GetBool("link"); link {
			fmt.Println(inviteLink(args[0], out.AccessCode, i.GroupKey))
			return nil
		}
		fmt.Printf("Invite code: %s\nExpires: %s\nTopic key: %s\n", out.AccessCode, out.ExpiresAt, i.GroupKey)
		return nil
	}}
	invite.Flags().Bool("link", false, "print one link (invite code and topic key in its #fragment) to open on the joining device")
	join := &cobra.Command{Use: "join TOPIC_ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		code, _ := cmd.Flags().GetString("code")
		group, _ := cmd.Flags().GetString("key")
		if code == "" || group == "" {
			return fmt.Errorf("--code and --key are required")
		}
		if _, e := decodeTopicKey(group); e != nil {
			return fmt.Errorf("--key: %w", e)
		}
		priv, pub, e := keypair()
		if e != nil {
			return e
		}
		i := identity{PrivateKey: base64.StdEncoding.EncodeToString(priv), PublicKey: base64.StdEncoding.EncodeToString(pub), GroupKey: group}
		d, e := makeClient(i).JoinTopic(args[0], code, i.PublicKey)
		if e != nil {
			return e
		}
		i.DeviceID = d.ID
		return save(args[0], i)
	}}
	join.Flags().String("code", "", "single-use invite code")
	join.Flags().String("key", "", "topic group key received from inviter")
	message := &cobra.Command{Use: "notify TOPIC_ID MESSAGE", Aliases: []string{"send"}, Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		i, e := load(args[0])
		if e != nil {
			return e
		}
		key, e := decodeTopicKey(i.GroupKey)
		if e != nil {
			return e
		}
		text := args[1]
		title, _ := cmd.Flags().GetString("title")
		thread, _ := cmd.Flags().GetString("thread")
		fields := map[string]any{"title": title, "body": text}
		if thread != "" {
			fields["thread"] = thread
		}
		if cmd.Flags().Changed("alert") {
			fields["alert"], _ = cmd.Flags().GetBool("alert")
		}
		if title != "" || len(fields) > 2 {
			b, _ := json.Marshal(fields)
			text = string(b)
		}
		ciphertext := base64.RawURLEncoding.EncodeToString(utilz.EncryptMessage(key, text, ""))
		return makeClient(i).Publish(args[0], ciphertext)
	}}
	message.Flags().String("title", "", "notification title (the message becomes its body)")
	message.Flags().String("thread", "", "what it is about: replaces the thread's last notification instead of adding one")
	message.Flags().Bool("alert", false, "true: make a sound even when it updates a thread; false: never make one")
	inbox := &cobra.Command{Use: "listen TOPIC_ID", Aliases: []string{"inbox"}, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		i, e := load(args[0])
		if e != nil {
			return e
		}
		key, e := decodeTopicKey(i.GroupKey)
		if e != nil {
			return e
		}
		fmt.Printf("Listening to topic %s from notification %d (Ctrl-C to stop)\n", args[0], i.LastSequence)
		api := makeClient(i)
		for {
			err := api.StreamNotifications(cmd.Context(), args[0], i.LastSequence, func(n client.Notification) error {
				raw, err := base64.RawURLEncoding.DecodeString(n.Ciphertext)
				if err != nil {
					fmt.Printf("%s [invalid ciphertext]\n", n.ID)
				} else if plain, err := utilz.DecryptMessage(key, raw); err != nil {
					fmt.Printf("%s [cannot decrypt]\n", n.ID)
				} else {
					fmt.Printf("%s %s\n", n.CreatedAt.Format("2006-01-02 15:04:05"), plain)
				}
				i.LastSequence = n.Sequence
				return save(args[0], i)
			})
			if cmd.Context().Err() != nil {
				return nil
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "SSE disconnected: %v; reconnecting\n", err)
			}
			timer := time.NewTimer(1500 * time.Millisecond)
			select {
			case <-cmd.Context().Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}}
	root.AddCommand(create, invite, join, message, inbox)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := root.ExecuteContext(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

// decodeTopicKey accepts the topic key as the CLI writes it (base64url) or as the web
// client does (standard base64, padded).
func decodeTopicKey(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	k, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil && len(k) != 32 {
		err = fmt.Errorf("topic key must be 32 bytes, got %d", len(k))
	}
	return k, err
}

// inviteLink carries the invite in the URL fragment, which browsers never send to the server.
func inviteLink(topic, code, key string) string {
	b, _ := json.Marshal(map[string]string{"topic_id": topic, "access_code": code, "group_key": key})
	return strings.TrimRight(apiURL, "/") + "/#join=" + base64.RawURLEncoding.EncodeToString(b)
}

func randomKey() []byte {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}

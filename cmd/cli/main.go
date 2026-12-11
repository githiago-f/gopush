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
		fmt.Printf("Invite code: %s\nExpires: %s\nTopic key: %s\n", out.AccessCode, out.ExpiresAt, i.GroupKey)
		return nil
	}}
	join := &cobra.Command{Use: "join TOPIC_ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		code, _ := cmd.Flags().GetString("code")
		group, _ := cmd.Flags().GetString("key")
		if code == "" || group == "" {
			return fmt.Errorf("--code and --key are required")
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
		key, e := base64.RawURLEncoding.DecodeString(i.GroupKey)
		if e != nil {
			return e
		}
		ciphertext := base64.RawURLEncoding.EncodeToString(utilz.EncryptMessage(key, args[1], ""))
		return makeClient(i).Publish(args[0], ciphertext)
	}}
	inbox := &cobra.Command{Use: "listen TOPIC_ID", Aliases: []string{"inbox"}, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		i, e := load(args[0])
		if e != nil {
			return e
		}
		key, e := base64.RawURLEncoding.DecodeString(i.GroupKey)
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
func randomKey() []byte {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}

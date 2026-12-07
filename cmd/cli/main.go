package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	gopushclient "github.com/githiago-f/gopush/internals/infra/gopush_client"
	"github.com/githiago-f/gopush/internals/infra/storage"
	"github.com/githiago-f/gopush/internals/utilz"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const BASE_URL = "http://localhost:8080"

var rootCmd = &cobra.Command{
	Use:   "gopush",
	Short: "Send push notifications with E2EE",
	Long: `gopush is an encripted notifications broker that lets you:
- Create a topic
- Invite your devices to a secret server
- Exchange end-to-end encripted information
	`,
}

var (
	topic           string
	newTopic        bool
	invite          bool
	setDefaultTopic bool

	keysPath   string
	inviteCode string

	message         string
	personalKeyPath string

	personalPrivKey string
	personalPublKey string
)

var rotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate own encription key",
	Long:  "Rotate own encription key, all your topics will be notified with the new public key",
	Run:   keysHandler,
}

var joinTopicCmd = &cobra.Command{
	Use:   "topic [topic-id]",
	Short: "Manage topics",
	Args:  cobra.ExactArgs(1),
	Run:   topicHandler,
}

var messagesCmd = &cobra.Command{
	Use:   "message",
	Short: "Manage messages",
	Run:   topicHandler,
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&keysPath, "keys-path", "k", "$HOME/.gopush/keys", "Custom path for public, group and private keys")

	joinTopicCmd.Flags().StringVarP(&inviteCode, "code", "c", "", "Invite code for accessing a topic on handshake")
	joinTopicCmd.Flags().BoolVarP(&invite, "invite", "i", false, "Generate invite code")
	joinTopicCmd.Flags().BoolVarP(&newTopic, "new", "n", false, "Create a new topic")
	joinTopicCmd.Flags().BoolVar(&setDefaultTopic, "default", false, "Default topic")

	messagesCmd.Flags().StringVarP(&message, "message", "m", "", "Message to be sent")
	messagesCmd.Flags().StringVarP(&topic, "topic", "t", "", "Topic id to connect")

	rootCmd.AddCommand(rotateCmd, joinTopicCmd, messagesCmd)

	setup()
}

func setup() {
	log.SetFlags(log.LstdFlags)

	viper.SetConfigName("gopher")
	viper.SetConfigType("yaml")
	viper.AddConfigPath("$HOME/.gopush")

	viper.SetDefault("keys-path", filepath.Join(os.Getenv("HOME"), ".gopush/keys"))

	viper.ReadInConfig()

	if viper.IsSet("topic") && strings.TrimSpace(topic) != "" {
		topic = viper.GetString("topic")
	}
	keysPath = viper.GetString("keys-path")
	personalKeyPath = filepath.Join(keysPath, ".personal")
}

func messageHandler(cmd *cobra.Command, args []string) {
	if strings.TrimSpace(topic) == "" {
		log.Fatal("topic is not defined")
	}

	if strings.TrimSpace(message) == "" {
		log.Fatal("message is required")
	}
}

func topicHandler(cmd *cobra.Command, args []string) {
	if strings.TrimSpace(args[0]) == "" {
		log.Fatal("Topic id is required")
	}

	if newTopic {
		newTopic := gopushclient.CreateTopic(BASE_URL, args[0])

		log.Printf("Created topic %v", newTopic.Id)
	}

	if invite {

	}
}

func keysHandler(cmd *cobra.Command, args []string) {
}

func main() {
	if !storage.Exists(personalKeyPath) {
		personalPrivKey, personalPublKey := utilz.KeyGen()

		storage.Save(personalKeyPath, personalPrivKey)
		storage.Save(personalKeyPath+".pub", personalPublKey)
	}

	if err := rootCmd.Execute(); err != nil {
		log.Fatalf("Failed to parse command: %v", err)
	}
}

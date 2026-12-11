package topic

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func openMigratedTestDB(t *testing.T) *sql.DB {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../../"))
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "test.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, name := range []string{"1_create_topic.up.sql", "2_update_topic.up.sql"} {
		applySQLFile(t, db, filepath.Join(root, "migrations", name))
	}
	if _, err := db.Exec(`INSERT INTO topics(id, owner_public_key) VALUES('legacy-topic', 'legacy-key')`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"3_create_topic_dev.up.sql", "4_create_topic_notifications.up.sql", "5_create_request_nonces.up.sql", "6_create_push_subscriptions.up.sql"} {
		applySQLFile(t, db, filepath.Join(root, "migrations", name))
	}
	return db
}

func applySQLFile(t *testing.T, db *sql.DB, path string) {
	t.Helper()
	sqlText, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(sqlText)); err != nil {
		t.Fatalf("apply %s: %v", filepath.Base(path), err)
	}
}

func TestMigrationsUpgradeLegacyTopicsAndRollback(t *testing.T) {
	db := openMigratedTestDB(t)
	var devices int
	if err := db.QueryRow(`SELECT COUNT(*) FROM topic_devices WHERE topic_id='legacy-topic' AND public_key='legacy-key'`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	if devices != 1 {
		t.Fatalf("expected legacy owner to become first device, got %d devices", devices)
	}
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Fatal("migration left a foreign key violation")
	}
	_ = rows.Close()

	_, source, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "../../../../migrations"))
	for _, name := range []string{"6_create_push_subscriptions.down.sql", "5_create_request_nonces.down.sql", "4_create_topic_notifications.down.sql", "3_create_topic_dev.down.sql", "2_update_topic.down.sql", "1_create_topic.down.sql"} {
		applySQLFile(t, db, filepath.Join(root, name))
	}
}

func TestInviteIsConsumedOnceAndRequiresActiveCreator(t *testing.T) {
	db := openMigratedTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	if _, err := db.Exec(`INSERT INTO topics(id, owner_public_key) VALUES('invite-topic', 'owner-key')`); err != nil {
		t.Fatal(err)
	}
	owner := &TopicDevice{ID: "owner-device", TopicID: "invite-topic", PublicKey: "owner-key"}
	if _, err := repo.CreateDevice(ctx, owner); err != nil {
		t.Fatal(err)
	}
	invite := &DeviceInvite{ID: "invite-id", TopicID: owner.TopicID, CreatedByDeviceID: owner.ID, CodeHash: "code-hash", ExpiresAt: time.Now().UTC().Add(time.Minute)}
	if err := repo.CreateInvite(ctx, invite); err != nil {
		t.Fatal(err)
	}
	expired := &DeviceInvite{ID: "expired-invite", TopicID: owner.TopicID, CreatedByDeviceID: owner.ID, CodeHash: "expired-hash", ExpiresAt: time.Now().UTC().Add(-time.Minute)}
	if err := repo.CreateInvite(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if err := repo.ConsumeInvite(ctx, owner.TopicID, expired.CodeHash, &TopicDevice{ID: "expired-device", TopicID: owner.TopicID, PublicKey: "expired-key"}); err != ErrInvalidInvite {
		t.Fatalf("expected expired invite rejection, got %v", err)
	}
	joined := &TopicDevice{ID: "joined-device", TopicID: owner.TopicID, PublicKey: "joined-key"}
	if err := repo.ConsumeInvite(ctx, owner.TopicID, invite.CodeHash, joined); err != nil {
		t.Fatal(err)
	}
	if err := repo.ConsumeInvite(ctx, owner.TopicID, invite.CodeHash, &TopicDevice{ID: "second-device", TopicID: owner.TopicID, PublicKey: "second-key"}); err != ErrInvalidInvite {
		t.Fatalf("expected consumed invite rejection, got %v", err)
	}
	registered, err := repo.FindDeviceByID(ctx, joined.ID)
	if err != nil || registered.PublicKey != joined.PublicKey {
		t.Fatalf("joined device missing: %#v, %v", registered, err)
	}

	if err := repo.RevokeDevice(ctx, owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.ConsumeInvite(ctx, owner.TopicID, invite.CodeHash, &TopicDevice{ID: "third-device", TopicID: owner.TopicID, PublicKey: "third-key"}); err != ErrInvalidInvite {
		t.Fatalf("expected revoked creator invite rejection, got %v", err)
	}
}

func TestNotificationCursorReturnsOnlyLaterTopicEvents(t *testing.T) {
	db := openMigratedTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO topics(id, owner_public_key) VALUES('events-topic', 'owner-key')`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateDevice(ctx, &TopicDevice{ID: "publisher", TopicID: "events-topic", PublicKey: "owner-key"}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ id, body string }{{"n1", "opaque-one"}, {"n2", "opaque-two"}} {
		if _, err := repo.PublishNotification(ctx, item.id, "events-topic", "publisher", item.body); err != nil {
			t.Fatal(err)
		}
	}
	events, err := repo.NotificationsAfter(ctx, "events-topic", 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != "n2" || events[0].Sequence != 2 {
		t.Fatalf("expected only sequence 2, got %#v", events)
	}
	if events[0].Ciphertext != "opaque-two" {
		t.Fatal("repository changed opaque notification payload")
	}
	if err := repo.RevokeDevice(ctx, "publisher"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PublishNotification(ctx, "n3", "events-topic", "publisher", "blocked"); err != ErrDeviceNotFound {
		t.Fatalf("expected revoked publisher to be rejected, got %v", err)
	}
}

func TestRequestNonceCannotBeReused(t *testing.T) {
	repo := NewRepository(openMigratedTestDB(t))
	ctx := context.Background()
	deadline := time.Now().UTC().Add(time.Minute)
	if err := repo.ConsumeNonce(ctx, "unique-nonce", deadline); err != nil {
		t.Fatal(err)
	}
	if err := repo.ConsumeNonce(ctx, "unique-nonce", deadline); err == nil {
		t.Fatal("expected nonce reuse to fail")
	}
}

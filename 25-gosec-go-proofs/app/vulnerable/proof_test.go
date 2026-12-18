package docs

// The same proofs run against the vulnerable and the fixed package; each prints EXPLOITED or BLOCKED.

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestProofSQLInjection(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		"CREATE TABLE users (name TEXT, email TEXT)",
		"INSERT INTO users VALUES ('asha','asha@kbx.local'), ('ravi','ravi@kbx.local'), ('mei','mei@kbx.local')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := FindUser(db, "nobody' OR '1'='1")
	if len(got) > 0 {
		t.Logf("PROOF sql-injection EXPLOITED: searching for \"nobody' OR '1'='1\" returned %d e-mail addresses", len(got))
	} else {
		t.Logf("PROOF sql-injection BLOCKED: the quote is part of the name, so nothing matches")
	}
}

func TestProofPredictableToken(t *testing.T) {
	token := NewResetToken()
	now := time.Now().Unix()
	guesses := 0
	for seed := now + 1; seed >= now-300; seed-- { // the attacker tries the last five minutes, second by second
		guesses++
		if TokenFromSeed(seed) == token {
			t.Logf("PROOF weak-random EXPLOITED: rebuilt the reset token %s... from the clock after %d guesses", token[:8], guesses)
			return
		}
	}
	t.Logf("PROOF weak-random BLOCKED: 302 guessed seeds, none rebuilds the token")
}

func TestProofPathTraversal(t *testing.T) {
	dir := t.TempDir()
	docs := filepath.Join(dir, "docs")
	_ = os.Mkdir(docs, 0o755)
	_ = os.WriteFile(filepath.Join(docs, "pricing.md"), []byte("# Pricing\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "db-password.txt"), []byte("s3cret-from-outside\n"), 0o600)
	data, err := ReadDoc(docs, "../db-password.txt")
	if err == nil {
		t.Logf("PROOF path-traversal EXPLOITED: ReadDoc(docs, \"../db-password.txt\") returned %q", string(data))
	} else {
		t.Logf("PROOF path-traversal BLOCKED: %v", err)
	}
}

func TestProofIgnoredError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// One trailing comma makes the file invalid JSON.
	_ = os.WriteFile(path, []byte(`{"require_auth": true, "admin_email": "ops@kbx.local",}`), 0o600)
	cfg := loadForProof(path)
	if !cfg.RequireAuth {
		t.Logf("PROOF unchecked-error EXPLOITED: a typo in config.json turned admin authentication off")
	} else {
		t.Logf("PROOF unchecked-error BLOCKED: the bad file is an error and authentication stays on")
	}
}

package docs

import (
	"database/sql"
	"fmt"
)

// FindUser looks a user up by name for the admin search box.
func FindUser(db *sql.DB, name string) ([]string, error) {
	rows, err := db.Query(fmt.Sprintf("SELECT email FROM users WHERE name = '%s'", name))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		out = append(out, email)
	}
	return out, rows.Err()
}

package docs

import "database/sql"

// FindUser looks a user up by name. The name is passed as a parameter, never as SQL.
func FindUser(db *sql.DB, name string) ([]string, error) {
	rows, err := db.Query("SELECT email FROM users WHERE name = ?", name)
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

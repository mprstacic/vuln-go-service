package main

import "database/sql"

// seed creates and populates the demo tables.
func seed(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)`,
		`CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, body TEXT)`,
		`INSERT INTO users (id, username, password, is_admin) VALUES
			(1, 'alice', 'alice-pw', 0),
			(2, 'bob',   'bob-pw',   0),
			(3, 'admin', 'admin-pw', 1)`,
		`INSERT INTO notes (id, owner_id, body) VALUES
			(1, 1, 'alice: lunch at noon'),
			(2, 1, 'alice: password hint is my dog''s name'),
			(3, 2, 'bob: standup notes'),
			(4, 3, 'admin: remember to rotate the prod keys')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

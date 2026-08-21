package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	_ = os.Remove("database.db")
	db, err := sql.Open("sqlite3", "database.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	schema := `
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, s3_key TEXT NOT NULL, owner_id INTEGER NOT NULL, required_role TEXT NOT NULL DEFAULT 'user');`
	if _, err = db.Exec(schema); err != nil {
		log.Fatal(err)
	}

	users := []struct{ name, pass, role string }{
		{"user01", "User01Pass!", "user"}, {"user02", "User02Pass!", "user"}, {"admin01", "Admin01Pass!", "admin"},
	}
	ids := map[string]int64{}
	for _, u := range users {
		h, _ := bcrypt.GenerateFromPassword([]byte(u.pass), bcrypt.DefaultCost)
		r, err := db.Exec("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", u.name, string(h), u.role)
		if err != nil {
			log.Fatal(err)
		}
		ids[u.name], _ = r.LastInsertId()
	}
	files := []struct{ name, key, owner, role string }{
		{"社内連絡.txt", "files/info.txt", "user01", "user"},
		{"研修資料.txt", "files/training.txt", "user02", "user"},
		{"管理者資料.txt", "files/admin.txt", "admin01", "admin"},
	}
	for _, f := range files {
		if _, err := db.Exec("INSERT INTO files(filename,s3_key,owner_id,required_role) VALUES(?,?,?,?)", f.name, f.key, ids[f.owner], f.role); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Println("database.db を初期化しました")
	fmt.Println("教材アカウント: user01/User01Pass! user02/User02Pass! admin01/Admin01Pass!")
}

package main

import (
	"database/sql"
	"fmt"
	"net/http"

	_ "github.com/glebarez/go-sqlite"
	"golang.org/x/crypto/bcrypt"
)

var db *sql.DB

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	var hashedPassword string
	query := "SELECT password FROM users WHERE username = ?"

	err := db.QueryRow(query, username).Scan(&hashedPassword)

	if err != nil {
		fmt.Println("Error fetching user:", err)
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	err = bcrypt.CompareHashAndPassword([]byte(hashedPassword), []byte(password))
	if err != nil {
		fmt.Println("Password mismatch:", err)
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	if username == "" || password == "" {
		http.Error(w, "Username and Password are requiered", http.StatusBadRequest)

		return
	}

	fmt.Println("Username:", username)
	fmt.Println("Password:", password)

	http.Redirect(w, r, "/success", http.StatusFound)

	w.Write([]byte("Correct Access"))
}

func registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	firstname := r.FormValue("firstname")
	lastname := r.FormValue("lastname")
	username := r.FormValue("username")
	email := r.FormValue("email")
	password := r.FormValue("password")
	birthdate := r.FormValue("birthdate")

	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)

	_, err = db.Exec("INSERT INTO users (firstname, lastname, username, email, password, birthdate) VALUES (?,?,?,?,?,?)",
		firstname, lastname, username, email, string(hash), birthdate)

	if err != nil {
		fmt.Print("Error error", err)
		http.Error(w, "User already exists", http.StatusInternalServerError)
		return
	}

	fmt.Println("Hashed password:", string(hash))

	http.Redirect(w, r, "/login.html", http.StatusFound)

	//w.Write([]byte("Registration complete, you can now log in"))

	fmt.Println("First name:", firstname)
	fmt.Println("Last name:", lastname)
	fmt.Println("Username:", username)
	fmt.Println("Email:", email)
	fmt.Println("Password:")
	fmt.Println("Birthdate:", birthdate)

}

func main() {

	var err error
	db, err = sql.Open("sqlite", "./users.db")
	if err != nil {
		panic(err)
	}

	query := `CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		firstname TEXT,
		lastname TEXT,
		username TEXT UNIQUE,
		email TEXT UNIQUE,
		birthdate TEXT,
		password TEXT
	);`
	_, err = db.Exec(query)
	if err != nil {
		panic(err)
	}

	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/register", registerHandler)

	http.HandleFunc("/success", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "../static/success.html")
	})

	fs := http.FileServer(http.Dir("../static"))
	http.Handle("/", fs)

	http.ListenAndServe(":8080", nil)
}

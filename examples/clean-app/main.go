package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	appEnv := os.Getenv("APP_ENV")
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dbURL := os.Getenv("DATABASE_URL")
	debug := os.Getenv("DEBUG") == "true"

	if dbURL == "" {
		log.Fatal("DATABASE_URL is required")
	}

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok env=%s debug=%t\n", appEnv, debug)
	})

	log.Printf("listening on :%s (env=%s)", port, appEnv)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	appEnv := os.Getenv("APP_ENV")
	port := os.Getenv("PORT")
	dbURL := os.Getenv("DATABASE_URL")
	maxRetries := os.Getenv("MAX_RETRIES")
	adminEmail := os.Getenv("ADMIN_EMAIL")

	// Intentionally undefined in .env and .env.schema
	webhookSecret := os.Getenv("STRIPE_WEBHOOK_SECRET")

	if dbURL == "" {
		log.Println("warning: DATABASE_URL is missing")
	}

	fmt.Printf(
		"broken-app env=%s port=%s retries=%s admin=%s webhook_set=%t\n",
		appEnv,
		port,
		maxRetries,
		adminEmail,
		webhookSecret != "",
	)
}

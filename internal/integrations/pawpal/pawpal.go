package pawpal

import (
	"fmt"
	"crypto/subtle"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) == 0 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}

	payloadRecord, _ := payload.(map[string]any)
	orderID, ok := payloadRecord["orderId"].(float64)
	if !ok || !isPositiveSafeInteger(orderID) {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	status, ok := payloadRecord["status"].(string)
	if !ok || status != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}

func isPositiveSafeInteger(n float64) bool {
	return n > 0 && n <= 1<<53-1 && n == math.Trunc(n)
}

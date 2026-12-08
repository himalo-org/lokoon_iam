package lokoonauth

import (
	"errors"
	"os"
	"testing"
)

// Against a running auth-service; skipped unless LOKOON_AUTH_ISSUER is set.
func TestLiveM2M(t *testing.T) {
	issuer := os.Getenv("LOKOON_AUTH_ISSUER")
	if issuer == "" {
		t.Skip("LOKOON_AUTH_ISSUER not set")
	}
	secret := os.Getenv("LOKOON_M2M_SECRET")
	if secret == "" {
		secret = "dev_iam_mgmt_api_secret_change_me"
	}
	cc := NewClientCredentials(issuer, "lokoon-iam-management-api", secret)
	tok, err := cc.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := cc.Token(ctx); again != tok {
		t.Fatal("second call not served from cache")
	}
	p, err := NewValidator(NewConfig(issuer, "lokoon-user-service")).Validate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientID != "lokoon-iam-management-api" {
		t.Fatalf("azp = %q", p.ClientID)
	}
	if _, err := NewValidator(NewConfig(issuer, "no-such-audience")).Validate(ctx, tok); !errors.Is(err, ErrAudience) {
		t.Fatalf("wrong audience: %v", err)
	}
	if _, err := NewClientCredentials(issuer, "lokoon-iam-management-api", "wrong").Token(ctx); !errors.Is(err, ErrUpstream) {
		t.Fatalf("bad secret: %v", err)
	}
}

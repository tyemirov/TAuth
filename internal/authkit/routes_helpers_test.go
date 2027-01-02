package authkit

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/api/idtoken"
)

type noopGoogleTokenValidator struct{}

func (noopGoogleTokenValidator) Validate(ctx context.Context, idToken string, audience string) (*idtoken.Payload, error) {
	return &idtoken.Payload{}, nil
}

func TestResolveGoogleValidatorCachesInstance(t *testing.T) {
	ProvideGoogleTokenValidator(nil)

	callCount := 0
	originalBuilder := newGoogleTokenValidator
	newGoogleTokenValidator = func(ctx context.Context) (GoogleTokenValidator, error) {
		callCount++
		return noopGoogleTokenValidator{}, nil
	}
	defer func() {
		newGoogleTokenValidator = originalBuilder
		ProvideGoogleTokenValidator(nil)
	}()

	first, firstErr := resolveGoogleValidator(context.Background())
	if firstErr != nil {
		t.Fatalf("expected first resolve to succeed: %v", firstErr)
	}
	if first == nil {
		t.Fatalf("expected validator")
	}

	second, secondErr := resolveGoogleValidator(context.Background())
	if secondErr != nil {
		t.Fatalf("expected second resolve to succeed: %v", secondErr)
	}
	if second == nil {
		t.Fatalf("expected cached validator")
	}

	if callCount != 1 {
		t.Fatalf("expected builder to be called once, got %d", callCount)
	}
}

func TestResolveGoogleValidatorReturnsConfiguredValidator(t *testing.T) {
	ProvideGoogleTokenValidator(noopGoogleTokenValidator{})
	defer ProvideGoogleTokenValidator(nil)

	validator, err := resolveGoogleValidator(context.Background())
	if err != nil {
		t.Fatalf("expected resolve to succeed: %v", err)
	}
	if validator == nil {
		t.Fatalf("expected validator")
	}
}

func TestResolveGoogleValidatorForwardsBuilderError(t *testing.T) {
	ProvideGoogleTokenValidator(nil)

	originalBuilder := newGoogleTokenValidator
	newGoogleTokenValidator = func(ctx context.Context) (GoogleTokenValidator, error) {
		return nil, errors.New("validator.build.failed")
	}
	defer func() {
		newGoogleTokenValidator = originalBuilder
		ProvideGoogleTokenValidator(nil)
	}()

	if _, err := resolveGoogleValidator(context.Background()); err == nil {
		t.Fatalf("expected resolve to fail")
	}
}

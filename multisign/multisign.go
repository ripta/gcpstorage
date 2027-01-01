// Package multisign generates presigned GCP storage URLs regardless of token source.
//
// A service account key signs locally. Every other credential signs through the IAM SignBlob API,
// as the service account that the credential belongs to or impersonates.
package multisign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"cloud.google.com/go/compute/metadata"
	credentials "cloud.google.com/go/iam/credentials/apiv1"
	"cloud.google.com/go/iam/credentials/apiv1/credentialspb"
	"cloud.google.com/go/storage"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/option"
)

// CredentialType selects how a Client signs URLs.
type CredentialType string

var (
	// CredentialTypeServiceAccountKey signs locally with a private key.
	CredentialTypeServiceAccountKey CredentialType = "SERVICE_ACCOUNT_KEY"
	// CredentialTypeWorkloadIdentity signs remotely through the IAM SignBlob API.
	CredentialTypeWorkloadIdentity CredentialType = "WORKLOAD_IDENTITY"
)

var (
	// ErrNoAccountID means that the credentials do not name a service account to sign as.
	ErrNoAccountID = errors.New("could not determine a service account from the credentials")
	// ErrInvalidCredentialType means that a Client has an unknown Type.
	ErrInvalidCredentialType = errors.New("invalid multisign credential type")
)

const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// Values of the "type" field in a JSON credentials file.
const (
	jsonTypeServiceAccount             = "service_account"
	jsonTypeImpersonatedServiceAccount = "impersonated_service_account"
	jsonTypeExternalAccount            = "external_account"
)

type credentialsFile struct {
	Type             string `json:"type"`
	ImpersonationURL string `json:"service_account_impersonation_url"`
}

// Client signs storage URLs as the service account GoogleAccessID.
type Client struct {
	Type           CredentialType
	GoogleAccessID string
	PrivateKey     []byte

	// tokenSource authenticates SignBlob calls. It is nil in a Client that was not built by New,
	// which falls back to the application default credentials.
	tokenSource oauth2.TokenSource
}

// New returns a Client that signs with cred.
//
// Unless cred holds a service account key, its tokens need the cloud-platform or iam scope, and its
// service account needs the iam.serviceAccounts.signBlob permission on itself. The Service Account
// Token Creator role grants that permission.
//
// The error wraps ErrNoAccountID when cred does not name a service account, such as a user login.
func New(ctx context.Context, cred *google.Credentials) (*Client, error) {
	if len(cred.JSON) > 0 {
		return newFromJSON(cred)
	}

	token, err := cred.TokenSource.Token()
	if err != nil {
		return nil, fmt.Errorf("retrieving credential token from source: %w", err)
	}

	acct, ok := token.Extra("oauth2.google.serviceAccount").(string)
	if !ok {
		return nil, fmt.Errorf("%w: the token did not come from the metadata server", ErrNoAccountID)
	}

	email, err := metadata.NewClient(nil).EmailWithContext(ctx, acct)
	if err != nil {
		return nil, fmt.Errorf("retrieving account from metadata source: %w", err)
	}

	return &Client{
		Type:           CredentialTypeWorkloadIdentity,
		GoogleAccessID: email,
		tokenSource:    cred.TokenSource,
	}, nil
}

func newFromJSON(cred *google.Credentials) (*Client, error) {
	var file credentialsFile
	if err := json.Unmarshal(cred.JSON, &file); err != nil {
		return nil, fmt.Errorf("parsing JSON credentials: %w", err)
	}

	switch file.Type {
	case jsonTypeServiceAccount:
		jwt, err := google.JWTConfigFromJSON(cred.JSON)
		if err != nil {
			return nil, fmt.Errorf("JWT from JSON: %w", err)
		}

		return &Client{
			Type:           CredentialTypeServiceAccountKey,
			GoogleAccessID: jwt.Email,
			PrivateKey:     jwt.PrivateKey,
		}, nil

	case jsonTypeImpersonatedServiceAccount, jsonTypeExternalAccount:
		email, ok := impersonatedEmail(file.ImpersonationURL)
		if !ok {
			return nil, fmt.Errorf("%w: %s credentials need a valid service_account_impersonation_url", ErrNoAccountID, file.Type)
		}

		return &Client{
			Type:           CredentialTypeWorkloadIdentity,
			GoogleAccessID: email,
			tokenSource:    cred.TokenSource,
		}, nil

	default:
		return nil, fmt.Errorf("%w: credential type %q cannot sign; use a service account key or impersonate a service account", ErrNoAccountID, file.Type)
	}
}

// impersonatedEmail extracts EMAIL from a URL that ends in "/serviceAccounts/EMAIL:generateAccessToken".
func impersonatedEmail(impersonationURL string) (string, bool) {
	_, resource, ok := strings.Cut(impersonationURL, "/serviceAccounts/")
	if !ok {
		return "", false
	}

	email, _, ok := strings.Cut(resource, ":")
	return email, ok && email != ""
}

// SignedURL returns a URL that grants the access described by opts to path in bucket.
// It sets the signing fields of opts itself. The caller supplies the rest, such as Method and Expires.
func (c *Client) SignedURL(ctx context.Context, bucket, path string, opts storage.SignedURLOptions) (string, error) {
	switch c.Type {
	case CredentialTypeWorkloadIdentity:
		opts.GoogleAccessID = c.GoogleAccessID
		opts.SignBytes = func(p []byte) ([]byte, error) {
			return c.signBlob(ctx, p)
		}
		return storage.SignedURL(bucket, path, &opts)

	case CredentialTypeServiceAccountKey:
		opts.GoogleAccessID = c.GoogleAccessID
		opts.PrivateKey = c.PrivateKey
		return storage.SignedURL(bucket, path, &opts)

	default:
		return "", ErrInvalidCredentialType
	}
}

func (c *Client) signBlob(ctx context.Context, payload []byte) (_ []byte, err error) {
	ts := c.tokenSource
	if ts == nil {
		cred, err := google.FindDefaultCredentials(ctx, cloudPlatformScope)
		if err != nil {
			return nil, fmt.Errorf("finding default credentials: %w", err)
		}
		ts = cred.TokenSource
	}

	icc, err := credentials.NewIamCredentialsRESTClient(ctx, option.WithHTTPClient(oauth2.NewClient(ctx, ts)))
	if err != nil {
		return nil, fmt.Errorf("creating new IAM credential client: %w", err)
	}
	defer func() {
		if closeErr := icc.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("closing IAM credential client: %w", closeErr)
		}
	}()

	res, err := icc.SignBlob(ctx, &credentialspb.SignBlobRequest{
		Name:    "projects/-/serviceAccounts/" + c.GoogleAccessID,
		Payload: payload,
	})
	if err != nil {
		return nil, fmt.Errorf("signing payload blob as %s: %w", c.GoogleAccessID, err)
	}

	return res.GetSignedBlob(), nil
}

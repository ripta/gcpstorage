package multisign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	testEmail     = "signer@example-project.iam.gserviceaccount.com"
	testToken     = "caller-token"
	testSignature = "signature-from-iam"

	impersonationURL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + testEmail + ":generateAccessToken"
)

// testExpires is far enough away that signing never rejects it as expired.
var testExpires = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

// testPayload is the V2 string to sign for a GET of bucket/object.
// See: https://cloud.google.com/storage/docs/access-control/signed-urls-v2
var testPayload = fmt.Sprintf("GET\n\n\n%d\n/bucket/object", testExpires.Unix())

type signBlobCall struct {
	Method        string
	URL           string
	Authorization string
	Payload       string
}

type signBlobBody struct {
	Payload []byte `json:"payload"`
}

// fakeIAM is an http.RoundTripper that stands in for the IAM credentials API.
type fakeIAM struct {
	status int
	calls  []signBlobCall
}

func (f *fakeIAM) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	var body signBlobBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}

	f.calls = append(f.calls, signBlobCall{
		Method:        req.Method,
		URL:           req.URL.Scheme + "://" + req.URL.Host + req.URL.Path,
		Authorization: req.Header.Get("Authorization"),
		Payload:       string(body.Payload),
	})

	res := `{"keyId":"key","signedBlob":"` + base64.StdEncoding.EncodeToString([]byte(testSignature)) + `"}`
	if f.status != http.StatusOK {
		res = `{"error":{"code":403,"message":"denied","status":"PERMISSION_DENIED"}}`
	}

	return &http.Response{
		StatusCode: f.status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(res)),
		Request:    req,
	}, nil
}

func (f *fakeIAM) context(t *testing.T) context.Context {
	t.Helper()
	return context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: f})
}

// isolateADC keeps the developer's own application default credentials out of the test.
func isolateADC(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
}

func startMetadataServer(t *testing.T) {
	t.Helper()

	mux := http.NewServeMux()
	serve := func(path, body string) {
		mux.HandleFunc("/computeMetadata/v1/"+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			_, _ = io.WriteString(w, body)
		})
	}
	serve("project/project-id", "example-project")
	serve("instance/service-accounts/default/email", testEmail+"\n")
	serve("instance/service-accounts/default/token", `{"access_token":"`+testToken+`","expires_in":3600,"token_type":"Bearer"}`)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(srv.URL, "http://"))
}

func staticCredentials(json string) *google.Credentials {
	return &google.Credentials{
		JSON:        []byte(json),
		TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: testToken}),
	}
}

func signTestURL(ctx context.Context, t *testing.T, c *Client) url.Values {
	t.Helper()

	signed, err := c.SignedURL(ctx, "bucket", "object", storage.SignedURLOptions{
		Method:  http.MethodGet,
		Expires: testExpires,
	})
	if err != nil {
		t.Fatalf("SignedURL: %v", err)
	}

	u, err := url.Parse(signed)
	if err != nil {
		t.Fatalf("parsing signed URL: %v", err)
	}
	return u.Query()
}

func assertSignedByIAM(t *testing.T, iam *fakeIAM, query url.Values) {
	t.Helper()

	if got := query.Get("GoogleAccessId"); got != testEmail {
		t.Errorf("GoogleAccessId = %q, want %q", got, testEmail)
	}
	if got, want := query.Get("Signature"), base64.StdEncoding.EncodeToString([]byte(testSignature)); got != want {
		t.Errorf("Signature = %q, want %q", got, want)
	}

	want := signBlobCall{
		Method:        http.MethodPost,
		URL:           "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + testEmail + ":signBlob",
		Authorization: "Bearer " + testToken,
		Payload:       testPayload,
	}
	if len(iam.calls) != 1 || iam.calls[0] != want {
		t.Errorf("signBlob calls = %+v, want one call %+v", iam.calls, want)
	}
}

type iamCredentialsTest struct {
	Name string
	JSON string
}

var iamCredentialsTests = []iamCredentialsTest{
	{
		Name: "impersonated service account",
		JSON: `{"type":"impersonated_service_account","service_account_impersonation_url":"` + impersonationURL + `"}`,
	},
	{
		Name: "external account impersonating a service account",
		JSON: `{"type":"external_account","service_account_impersonation_url":"` + impersonationURL + `"}`,
	},
}

func TestSignedURLWithImpersonatedCredentials(t *testing.T) {
	for _, test := range iamCredentialsTests {
		t.Run(test.Name, func(t *testing.T) {
			isolateADC(t)
			iam := &fakeIAM{status: http.StatusOK}
			ctx := iam.context(t)

			c, err := New(ctx, staticCredentials(test.JSON))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			assertSignedByIAM(t, iam, signTestURL(ctx, t, c))
		})
	}
}

// The metadata server supplies the account, and the caller's own token must sign.
func TestSignedURLWithMetadataCredentials(t *testing.T) {
	isolateADC(t)
	startMetadataServer(t)
	iam := &fakeIAM{status: http.StatusOK}
	ctx := iam.context(t)

	// An unusable default proves that signing uses the credentials given to New.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/credentials.json")

	c, err := New(t.Context(), &google.Credentials{TokenSource: google.ComputeTokenSource("")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.Type != CredentialTypeWorkloadIdentity {
		t.Errorf("Type = %q, want %q", c.Type, CredentialTypeWorkloadIdentity)
	}
	assertSignedByIAM(t, iam, signTestURL(ctx, t, c))
}

// Callers can build a Client by hand, which leaves only the default credentials to sign with.
func TestSignedURLWithLiteralClient(t *testing.T) {
	isolateADC(t)
	startMetadataServer(t)
	iam := &fakeIAM{status: http.StatusOK}

	c := &Client{Type: CredentialTypeWorkloadIdentity, GoogleAccessID: testEmail}
	assertSignedByIAM(t, iam, signTestURL(iam.context(t), t, c))
}

func TestSignedURLWithServiceAccountKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := json.Marshal(map[string]string{
		"type":         "service_account",
		"client_email": testEmail,
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := New(t.Context(), &google.Credentials{JSON: cred})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	query := signTestURL(t.Context(), t, c)

	if got := query.Get("GoogleAccessId"); got != testEmail {
		t.Errorf("GoogleAccessId = %q, want %q", got, testEmail)
	}
	sig, err := base64.StdEncoding.DecodeString(query.Get("Signature"))
	if err != nil {
		t.Fatalf("decoding signature: %v", err)
	}
	sum := sha256.Sum256([]byte(testPayload))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
}

type noAccountTest struct {
	Name string
	Cred *google.Credentials
}

var noAccountTests = []noAccountTest{
	{Name: "user login", Cred: staticCredentials(`{"type":"authorized_user"}`)},
	{Name: "external account without impersonation", Cred: staticCredentials(`{"type":"external_account"}`)},
	{
		Name: "malformed impersonation URL",
		Cred: staticCredentials(`{"type":"external_account","service_account_impersonation_url":"https://example.com/"}`),
	},
	{Name: "token that names no account", Cred: staticCredentials("")},
}

func TestNewWithoutAccount(t *testing.T) {
	for _, test := range noAccountTests {
		t.Run(test.Name, func(t *testing.T) {
			if _, err := New(t.Context(), test.Cred); !errors.Is(err, ErrNoAccountID) {
				t.Errorf("New error = %v, want ErrNoAccountID", err)
			}
		})
	}
}

func TestNewWithMalformedJSON(t *testing.T) {
	if _, err := New(t.Context(), staticCredentials("{")); err == nil {
		t.Error("New succeeded, want an error")
	}
}

func TestSignedURLReportsIAMFailure(t *testing.T) {
	iam := &fakeIAM{status: http.StatusForbidden}
	ctx := iam.context(t)

	c, err := New(ctx, staticCredentials(iamCredentialsTests[0].JSON))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = c.SignedURL(ctx, "bucket", "object", storage.SignedURLOptions{Method: http.MethodGet, Expires: testExpires})
	if err == nil || !strings.Contains(err.Error(), testEmail) {
		t.Errorf("SignedURL error = %v, want one naming %s", err, testEmail)
	}
}

func TestSignedURLWithInvalidType(t *testing.T) {
	_, err := (&Client{}).SignedURL(t.Context(), "bucket", "object", storage.SignedURLOptions{})
	if !errors.Is(err, ErrInvalidCredentialType) {
		t.Errorf("SignedURL error = %v, want ErrInvalidCredentialType", err)
	}
}

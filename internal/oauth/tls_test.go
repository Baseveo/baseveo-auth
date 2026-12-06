package oauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/oauth"
)

const providerHost = "provider.example.com"

// providerCertificate is a self-signed certificate for providerHost, so the handshake can be
// verified against a pool that trusts only it.
func providerCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: providerHost},
		DNSNames:     []string{providerHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(certificateBytes)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{certificateBytes}, PrivateKey: key, Leaf: parsed}, pool
}

// handshakeResult is what each side saw of one TLS handshake.
type handshakeResult struct {
	client      tls.ConnectionState
	clientError error
	serverError error
}

// handshake connects the TLS settings of the providers' HTTP client to an in-memory server that
// allows at most serverMaximumVersion.
func handshake(t *testing.T, serverMaximumVersion uint16) handshakeResult {
	t.Helper()
	certificate, pool := providerCertificate(t)
	clientConnection, serverConnection := net.Pipe()
	t.Cleanup(func() {
		assert.NoError(t, clientConnection.Close())
		assert.NoError(t, serverConnection.Close())
	})

	server := tls.Server(serverConnection, &tls.Config{Certificates: []tls.Certificate{certificate}, MaxVersion: serverMaximumVersion})
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.HandshakeContext(t.Context())
	}()

	transport, isTransport := oauth.NewHTTPClient(time.Second).Transport.(*http.Transport)
	require.True(t, isTransport)
	config := transport.TLSClientConfig.Clone()
	// The client trusts the system roots in production; here only the test certificate is trusted.
	config.RootCAs = pool
	config.ServerName = providerHost
	client := tls.Client(clientConnection, config)
	clientError := client.HandshakeContext(t.Context())
	if clientError != nil {
		// Unblocks the server, which may still be waiting for the client's next message.
		require.NoError(t, clientConnection.Close())
	}
	return handshakeResult{client: client.ConnectionState(), clientError: clientError, serverError: <-serverErrors}
}

func TestProviderConnectionUsesTLS13WithHybridPostQuantumKeyExchange(t *testing.T) {
	result := handshake(t, tls.VersionTLS13)

	require.NoError(t, result.clientError)
	require.NoError(t, result.serverError)
	assert.Equal(t, uint16(tls.VersionTLS13), result.client.Version)
	assert.Equal(t, tls.X25519MLKEM768, result.client.CurveID)
}

func TestProviderConnectionRefusesAServerLimitedToTLS12(t *testing.T) {
	result := handshake(t, tls.VersionTLS12)

	require.ErrorContains(t, result.clientError, "protocol version")
	assert.Error(t, result.serverError)
}

func TestHTTPClientGivesUpAfterTheTimeout(t *testing.T) {
	client := oauth.NewHTTPClient(7 * time.Second)

	assert.Equal(t, 7*time.Second, client.Timeout)
}

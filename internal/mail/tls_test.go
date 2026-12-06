package mail

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testHost = "smtp.example.com"

// serverCertificate is a self-signed certificate for testHost, so the handshake can be verified
// against a pool that trusts only it.
func serverCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testHost},
		DNSNames:     []string{testHost},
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

// handshake connects the sender's TLS settings to an in-memory server that allows at most
// serverMaximumVersion.
func handshake(t *testing.T, serverMaximumVersion uint16) handshakeResult {
	t.Helper()
	certificate, pool := serverCertificate(t)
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

	config := newTestSender(t).tlsConfig()
	// The sender trusts the system roots in production; here only the test certificate is trusted.
	config.RootCAs = pool
	client := tls.Client(clientConnection, config)
	clientError := client.HandshakeContext(t.Context())
	if clientError != nil {
		// Unblocks the server, which may still be waiting for the client's next message.
		require.NoError(t, clientConnection.Close())
	}
	return handshakeResult{client: client.ConnectionState(), clientError: clientError, serverError: <-serverErrors}
}

func TestSMTPConnectionUsesTLS13WithHybridPostQuantumKeyExchange(t *testing.T) {
	result := handshake(t, tls.VersionTLS13)

	require.NoError(t, result.clientError)
	require.NoError(t, result.serverError)
	assert.Equal(t, uint16(tls.VersionTLS13), result.client.Version)
	assert.Equal(t, tls.X25519MLKEM768, result.client.CurveID)
}

func TestSMTPConnectionRefusesAServerLimitedToTLS12(t *testing.T) {
	result := handshake(t, tls.VersionTLS12)

	require.ErrorContains(t, result.clientError, "protocol version")
	assert.Error(t, result.serverError)
}

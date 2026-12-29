package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"

	"github.com/timedgate/timedgate/pkg/awsauth"
	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/services/connector/internal/doctor"
	"github.com/timedgate/timedgate/services/connector/internal/enroll"
	"github.com/timedgate/timedgate/services/connector/internal/guacfilter"
	"github.com/timedgate/timedgate/services/connector/internal/livewatch"
	"github.com/timedgate/timedgate/services/connector/internal/proxy"
	"github.com/timedgate/timedgate/services/connector/internal/recording"
	"github.com/timedgate/timedgate/services/connector/internal/sshca"
	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

// TimedGate Production Customer VPC Connector:
// - Outbound-only mTLS 1.3 + Yamux (zero inbound firewall ports; supports corporate HTTPS_PROXY CONNECT)
// - Direct Customer-IdP OIDC nonce + BYO Ed25519 verification with persistent JTI store
// - Air-gapped apache/guacd behind Connector-owned SSRF-guarded ephemeral TCP bridge
// - Hard local monotonic kill-switch + live +30m ExtensionGrant + 45s Wi-Fi drop reconnect hold
// - Real-time SSH high-risk command & paste-in interception (livewatch)
// - Streaming S3 WORM Multipart .guac SHA-256 recording tee + symlink-safe O_NOFOLLOW SSH typescript harvest

type liveSession struct {
	jti           string
	isGuac        bool
	grantMeta     *grant.GrantPayload
	grantDigest   string
	proofHash     [32]byte
	killCh        chan struct{}
	triggerKill   func(reason string)
	extendTTL     func(newExp time.Time)
	streamMu      sync.Mutex
	streamWriteMu sync.Mutex
	curStream     net.Conn
	streamClosed  bool
	attachCh      chan net.Conn
	doneCh        chan struct{}
	obsMu         sync.Mutex
	obsClosed     bool
	observers     map[string]*shadowObserver
	sizeZeroInstr []byte
	replayInstrs  [][]byte
	replayBytes   int
}

func (ls *liveSession) writeStreamFrame(ft byte, payload []byte) error {
	ls.streamWriteMu.Lock()
	defer ls.streamWriteMu.Unlock()
	ls.streamMu.Lock()
	s := ls.curStream
	ls.streamMu.Unlock()
	if s == nil {
		return io.ErrClosedPipe
	}
	return writeFrame(s, ft, payload)
}

func (ls *liveSession) closeStreamOnKill() {
	ls.streamMu.Lock()
	ls.streamClosed = true
	if ls.curStream != nil {
		_ = ls.curStream.Close()
		ls.curStream = nil
	}
	ls.streamMu.Unlock()
}

func (ls *liveSession) acceptAttachedStream(newStream net.Conn) bool {
	ls.streamMu.Lock()
	if ls.streamClosed {
		ls.streamMu.Unlock()
		_ = newStream.Close()
		return false
	}
	ls.curStream = newStream
	ls.streamMu.Unlock()
	return true
}

func (ls *liveSession) sendSessionError(se grant.SessionError) {
	if b, err := json.Marshal(se); err == nil {
		_ = ls.writeStreamFrame(grant.FrameTypeError, b)
	}
}

func (ls *liveSession) isClosed() bool {
	if ls.obsClosed {
		return true
	}
	if ls.killCh != nil {
		select {
		case <-ls.killCh:
			return true
		default:
		}
	}
	if ls.doneCh != nil {
		select {
		case <-ls.doneCh:
			return true
		default:
		}
	}
	return false
}

type Runtime struct {
	verifier             *grant.Verifier
	vaultRouter          *vault.Router
	sshUserCA            *sshca.UserCA
	s3Uploader           *recording.S3WORMUploader
	allowedCIDRs         []*net.IPNet
	guacdAddr            string
	bridgeHost           string
	bridgeListenIP       string
	recordingsDir        string
	tsDir                string
	apiBaseURL           string
	relayRegion          string
	connID               string
	clientCertPEM        func() []byte
	clientSigner         func() crypto.Signer
	reconnectHold        time.Duration
	maxSessions          int
	managedS3Client      *http.Client
	managedS3RetryDelay  time.Duration
	allowTestS3PutURL    bool
	sessMu               sync.Mutex
	shuttingDown         bool
	pendingSessions      int
	activeSessions       map[string]*liveSession
	revokedJTIs          map[string]time.Time
	sessionWG            sync.WaitGroup
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		wantReady := false
		for _, a := range os.Args[2:] {
			if a == "--ready" {
				wantReady = true
			}
		}
		if err := runLocalHealthcheck(wantReady); err != nil {
			fmt.Fprintf(os.Stderr, "unhealthy: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ssh-ca-pubkey" {
		ca, err := sshca.LoadOrCreate(os.Getenv("TG_SSH_CA_PRIVATE_KEY"), os.Getenv("TG_SSH_CA_KEY_FILE"), os.Getenv("TG_CERT_STATE_DIR"))
		if err != nil {
			log.Fatalf("[connector] load SSH User CA: %v", err)
		}
		fmt.Println(ca.AuthorizedCAKeyLine())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		results := doctor.RunPreflight(context.Background(), doctor.Config{
			GuacdAddr:     envOr("GUACD_ADDR", "guacd:4822"),
			IDPJWKSURL:    os.Getenv("TG_IDP_JWKS_URL"),
			RelayHealth:   envOr("TG_RELAY_HEALTH_URL", "https://wss-east.timedgate.com/healthz"),
			AllowedCIDRs:  envOr("TG_ALLOWED_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"),
			RecordingsDir: envOr("RECORDINGS_DIR", "/var/run/recordings"),
			VaultPrefix:   envOr("TG_VAULT_PREFIX", "timedgate/"),
		})
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		for _, r := range results {
			if !r.Passed {
				os.Exit(1)
			}
		}
		return
	}

	cidrs, err := grant.ParseCIDRs(envOr("TG_ALLOWED_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"))
	if err != nil {
		log.Fatalf("[connector] invalid TG_ALLOWED_CIDRS: %v", err)
	}

	var byoPub ed25519.PublicKey
	var byoPubs []ed25519.PublicKey
	var byoPubsByEmail map[string][]ed25519.PublicKey
	rawBYO := strings.TrimSpace(envOr("TG_BYO_APPROVER_PUBKEYS", os.Getenv("TG_BYO_APPROVER_PUBKEY")))
	if rawBYO != "" {
		byoPub, byoPubs, byoPubsByEmail, err = parseBYOApproverKeys(rawBYO)
		if err != nil {
			log.Fatalf("[connector] parse TG_BYO_APPROVER_PUBKEY(S): %v", err)
		}
	} else if pubFile := os.Getenv("IDP_PUB_KEY_FILE"); pubFile != "" {
		byoPub, err = loadEd25519Pub(pubFile)
		if err != nil {
			log.Fatalf("[connector] load BYO Ed25519 public key: %v", err)
		}
		byoPubs = []ed25519.PublicKey{byoPub}
	}

	vaultPrefix := strings.TrimSpace(envOr("TG_VAULT_PREFIX", "timedgate/"))
	if vaultPrefix != "" && !strings.HasSuffix(vaultPrefix, "/") {
		vaultPrefix += "/"
	}
	sharedAWSAuth := &awsauth.Provider{}

	fileSecretsDir := envOr("TG_FILE_SECRET_DIR", envOr("TG_FILE_SECRETS_DIR", "/run/secrets/timedgate"))
	providers := map[string]vault.Provider{
		"aws-sm":      &vault.AWSSecretsManagerProvider{CredsProvider: sharedAWSAuth},
		"az-kv":       &vault.AzureKeyVaultProvider{},
		"vault":       &vault.HashiCorpVaultProvider{Addr: os.Getenv("VAULT_ADDR"), Token: os.Getenv("VAULT_TOKEN"), Namespace: os.Getenv("VAULT_NAMESPACE"), AllowedMounts: splitCSV(os.Getenv("TG_VAULT_ALLOWED_MOUNTS"))},
		"gcp-sm":      &vault.GCPSecretManagerProvider{AllowedProjects: splitCSV(os.Getenv("TG_GCP_ALLOWED_PROJECTS")), StaticToken: os.Getenv("GCP_ACCESS_TOKEN")},
		"ssh-ca":      vault.EphemeralSSHCAProvider{AllowedPrincipals: splitCSV(os.Getenv("TG_SSH_CA_ALLOWED_PRINCIPALS"))},
		"file-secret": &vault.FileSecretProvider{BaseDir: fileSecretsDir, AllowedPrefix: vaultPrefix},
		"1p": &vault.OnePasswordProvider{
			ConnectURL: os.Getenv("OP_CONNECT_URL"),
			APIToken:   os.Getenv("OP_CONNECT_TOKEN"),
		},
	}
	if err := registerDevVaultFallback(providers, envOr("RELAY_MTLS_ADDR", "")); err != nil {
		log.Fatalf("[connector] FATAL: %v", err)
	}

	var s3Up *recording.S3WORMUploader
	if bucket := os.Getenv("TG_S3_BUCKET"); bucket != "" {
		s3Up = &recording.S3WORMUploader{
			Bucket:        bucket,
			Region:        envOr("TG_S3_REGION", "us-east-1"),
			Endpoint:      os.Getenv("TG_S3_ENDPOINT"),
			AccessKeyID:   os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretKey:     os.Getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:  os.Getenv("AWS_SESSION_TOKEN"),
			CredsProvider: sharedAWSAuth,
			RetentionDays: envInt("TG_S3_RETENTION_DAYS", 365),
			LockMode:      envOr("TG_S3_LOCK_MODE", "GOVERNANCE"),
		}
		log.Printf("[connector] S3 WORM uploader enabled bucket=%s region=%s lock=%s", s3Up.Bucket, s3Up.Region, s3Up.LockMode)
	}

	rt := &Runtime{
		vaultRouter: &vault.Router{
			AllowedPrefix:              vaultPrefix,
			AllowedOnePasswordVaultIDs: splitCSV(os.Getenv("TG_1P_ALLOWED_VAULTS")),
			AllowedAzureVaultNames:     splitCSV(os.Getenv("TG_AZ_ALLOWED_VAULTS")),
			Providers:                  providers,
		},
		s3Uploader:     s3Up,
		allowedCIDRs:   cidrs,
		guacdAddr:      envOr("GUACD_ADDR", "guacd:4822"),
		bridgeHost:     envOr("BRIDGE_ADVERTISE_HOST", "connector"),
		bridgeListenIP: strings.TrimSpace(os.Getenv("BRIDGE_LISTEN_IP")),
		recordingsDir:  envOr("RECORDINGS_DIR", "/var/run/recordings"),
		tsDir:          envOr("TYPESCRIPT_DIR", "/var/run/guac-ts"),
		apiBaseURL:     strings.TrimRight(envOr("TG_API_BASE_URL", "https://api.timedgate.com"), "/"),
		relayRegion:    envOr("RELAY_REGION", "us-east-1"),
		reconnectHold:  time.Duration(envInt("TG_RECONNECT_HOLD_SEC", 45)) * time.Second,
		maxSessions:    envInt("TG_MAX_CONCURRENT_SESSIONS", 25),
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}
	if err := os.MkdirAll(rt.recordingsDir, 0o700); err != nil {
		log.Printf("[connector] warning: mkdir %s: %v", rt.recordingsDir, err)
	}
	// Ensure shared guacd typescript volume is group-writable (gid=1000 guacd) even if Docker initialized it 0755!
	if rt.tsDir != "" {
		_ = os.MkdirAll(rt.tsDir, 0o770)
		_ = os.Chmod(rt.tsDir, 0o770)
	}

	relayAddr := envOr("RELAY_MTLS_ADDR", "relay:8443")
	proxyURL := envOr("TG_HTTPS_PROXY", os.Getenv("HTTPS_PROXY"))

	var tlsCfg *tls.Config
	var certOrgID, certPoolID, certConnID string
	stateDir := strings.TrimSpace(os.Getenv("TG_CERT_STATE_DIR"))
	bootTok := strings.TrimSpace(os.Getenv("TG_ENROLL_TOKEN"))
	if bootTok != "" || stateDir != "" {
		enrollURL := envOr("TG_ENROLL_URL", "https://api.timedgate.com/v1/connectors/enroll")
		renewURL := envOr("TG_RENEW_URL", "https://api.timedgate.com/v1/connectors/renew")
		hostName, _ := os.Hostname()
		enrollMgr := &enroll.Manager{
			StateDir:    stateDir,
			ReplicaSlot: strings.TrimSpace(os.Getenv("TG_REPLICA_ID")),
		}
		loaded, loadErr := enrollMgr.LoadFromDisk()
		if loadErr != nil {
			log.Printf("[connector] warning: could not restore persisted cert from %s: %v", stateDir, loadErr)
		}
		if loaded {
			log.Printf("[connector] restored persisted mTLS cert from %s; expires %s (skipped consumed tg_boot_*)", stateDir, enrollMgr.NotAfter().Format(time.RFC3339))
		} else if bootTok != "" {
			if err := enrollMgr.EnrollWithToken(context.Background(), enrollURL, bootTok, hostName); err != nil {
				log.Fatalf("[connector] bootstrap mTLS enrollment failed: %v", err)
			}
			log.Printf("[connector] enrolled via single-use token; mTLS cert expires %s (auto-rotation active)", enrollMgr.NotAfter().Format(time.RFC3339))
		} else {
			log.Fatalf("[connector] no persisted cert in %s and TG_ENROLL_TOKEN is unset", stateDir)
		}
		certOrgID, certPoolID, certConnID, _ = enrollMgr.CurrentSPIFFE()
		caPool := x509.NewCertPool()
		caPool.AppendCertsFromPEM(enrollMgr.CAPEM())
		rt.clientCertPEM = enrollMgr.CurrentCertPEM
		rt.clientSigner = enrollMgr.CurrentSigner
		tlsCfg = &tls.Config{
			MinVersion:           tls.VersionTLS13,
			GetClientCertificate: enrollMgr.GetClientCertificate,
			RootCAs:              caPool,
			ServerName:           envOr("RELAY_TLS_SERVER_NAME", "tunnel-east.timedgate.com"),
		}
		// Immediately check if restored cert is already inside Day-23 renewal window, then check hourly.
		if _, rerr := enrollMgr.RotateIfNeeded(context.Background(), renewURL, hostName, 7*24*time.Hour); rerr != nil {
			log.Printf("[connector-pki] initial cert rotation check failed: %v", rerr)
		}
		go func() {
			tk := time.NewTicker(time.Hour)
			defer tk.Stop()
			for range tk.C {
				if _, rerr := enrollMgr.RotateIfNeeded(context.Background(), renewURL, hostName, 7*24*time.Hour); rerr != nil {
					log.Printf("[connector-pki] hourly cert rotation failed (will retry): %v", rerr)
				}
			}
		}()
	} else {
		certFile := envOr("CONN_CERT_FILE", "/certs/connector.cert.pem")
		tlsCfg, err = buildClientMTLS(
			envOr("CA_CERT_FILE", "/certs/ca.cert.pem"),
			certFile,
			envOr("CONN_KEY_FILE", "/certs/connector.key.pem"),
		)
		if err != nil {
			log.Fatalf("[connector] build mTLS config: %v", err)
		}
		if rawCert, rerr := os.ReadFile(certFile); rerr == nil {
			rt.clientCertPEM = func() []byte { return rawCert }
			if blk, _ := pem.Decode(rawCert); blk != nil {
				if leaf, perr := x509.ParseCertificate(blk.Bytes); perr == nil {
					for _, u := range leaf.URIs {
						if u.Scheme == "spiffe" && (u.Host == "timedgate.com" || u.Host == "timedgate.io") {
							parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
							if len(parts) == 6 && parts[0] == "org" && parts[2] == "pool" && parts[4] == "conn" {
								certOrgID, certPoolID, certConnID = parts[1], parts[3], parts[5]
							}
						}
					}
				}
			}
		}
		if len(tlsCfg.Certificates) > 0 {
			if s, ok := tlsCfg.Certificates[0].PrivateKey.(crypto.Signer); ok {
				rt.clientSigner = func() crypto.Signer { return s }
			}
		}
	}

	rt.connID = certConnID
	// Auto-anchor OrgID & PoolID from the CA-signed SPIFFE cert SAN if env vars were left empty (fail-closed!)
	orgAnchor := strings.TrimSpace(os.Getenv("TG_ORG_ID"))
	if orgAnchor == "" {
		orgAnchor = certOrgID
	}
	poolAnchor := strings.TrimSpace(os.Getenv("TG_POOL_ID"))
	if poolAnchor == "" {
		poolAnchor = certPoolID
	}
	if orgAnchor == "" {
		log.Fatal("[connector] FATAL: TG_ORG_ID is unset and could not be derived from SPIFFE client certificate (fail-closed)")
	}
	idpIssuer := strings.TrimSpace(os.Getenv("TG_IDP_ISSUER"))
	idpAud := strings.TrimSpace(os.Getenv("TG_IDP_CLIENT_ID"))
	idpJWKS := strings.TrimSpace(os.Getenv("TG_IDP_JWKS_URL"))
	hasOIDC := idpIssuer != "" && idpAud != "" && idpJWKS != ""
	hasBYO := len(byoPub) == ed25519.PublicKeySize
	var breakGlassPub ed25519.PublicKey
	if bgRaw := strings.TrimSpace(os.Getenv("TG_BREAKGLASS_PUBKEY")); bgRaw != "" {
		if pk, perr := parseEd25519PubEnv(bgRaw); perr == nil {
			breakGlassPub = pk
		}
	}
	var shadowPub ed25519.PublicKey
	if shRaw := strings.TrimSpace(os.Getenv("TG_SHADOW_ATTEST_PUBKEY")); shRaw != "" {
		if pk, perr := parseEd25519PubEnv(shRaw); perr == nil {
			shadowPub = pk
		}
	} else if len(breakGlassPub) == ed25519.PublicKeySize {
		shadowPub = breakGlassPub
	}
	webauthnPubs, webauthnPubsByEmail := parseWebAuthnApproverKeys(os.Getenv("TG_WEBAUTHN_APPROVER_PUBKEYS"))
	hasWebAuthn := len(webauthnPubs) > 0
	if !hasOIDC && !hasBYO && !hasWebAuthn {
		log.Fatal("[connector] FATAL: must configure OIDC, TG_BYO_APPROVER_PUBKEY, or TG_WEBAUTHN_APPROVER_PUBKEYS (fail-closed)")
	}

	sshCA, sshCAErr := sshca.LoadOrCreate(os.Getenv("TG_SSH_CA_PRIVATE_KEY"), os.Getenv("TG_SSH_CA_KEY_FILE"), stateDir)
	if sshCAErr != nil {
		log.Printf("[connector] warning: SSH User CA init failed: %v", sshCAErr)
	} else {
		rt.sshUserCA = sshCA
		log.Printf("[connector] in-VPC Ephemeral OpenSSH User CA ready: %s", sshCA.AuthorizedCAKeyLine())
	}

	defaultJTIPath := "/tmp/timedgate_jtis.json"
	if stateDir != "" {
		defaultJTIPath = filepath.Join(stateDir, "jtis.json")
	}
	jtiStorePath := envOr("TG_JTI_STORE_PATH", defaultJTIPath)
	if err := validateJTIStorePath(jtiStorePath, os.Getenv("TG_ALLOW_EPHEMERAL_JTI") == "1"); err != nil {
		log.Fatalf("[connector] FATAL: %v", err)
	}
	rt.verifier = grant.NewVerifier(grant.VerifierConfig{
		OrgID:                          orgAnchor,
		PoolID:                         poolAnchor,
		ExpectedIssuer:                 idpIssuer,
		ExpectedAudience:               idpAud,
		JWKSURL:                        idpJWKS,
		BYOApproverPubKey:              byoPub,
		BYOApproverPubKeys:             byoPubs,
		BYOApproverPubKeysByEmail:      byoPubsByEmail,
		WebAuthnApproverPubKeys:        webauthnPubs,
		WebAuthnApproverPubKeysByEmail: webauthnPubsByEmail,
		WebAuthnAllowedRPIDs:           splitCSV(os.Getenv("TG_WEBAUTHN_ALLOWED_RP_IDS")),
		WebAuthnAllowedOrigins:         splitCSV(os.Getenv("TG_WEBAUTHN_ALLOWED_ORIGINS")),
		BreakGlassPubKey:               breakGlassPub,
		ShadowAttestPubKey:             shadowPub,
		RequireShadowProof:             os.Getenv("TG_REQUIRE_SHADOW_PROOF") == "1",
		AllowUnverifiedShadow:          os.Getenv("TG_ALLOW_UNVERIFIED_SHADOW") == "1",
		AllowedSecretPrefix:            vaultPrefix,
		LocalMaxTTL:                    time.Duration(envInt("TG_LOCAL_MAX_TTL_SEC", 14400)) * time.Second,
		JTIStorePath:                   jtiStorePath,
	})
	log.Printf("[connector] zero-trust anchors pinned: org=%s pool=%s oidc=%v byo_ed25519=%v webauthn=%v", orgAnchor, poolAnchor, hasOIDC, hasBYO, hasWebAuthn)

	sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	rt.startConnectorHeartbeatLoop(sigCtx)
	rt.startAWSDiscoveryLoop(sigCtx, sharedAWSAuth)

	backoff := time.Second
	for sigCtx.Err() == nil {
		if proxyURL != "" {
			log.Printf("[connector] dialing outbound mTLS 1.3 relay %s via corporate HTTPS_PROXY...", relayAddr)
		} else {
			log.Printf("[connector] dialing outbound mTLS 1.3 relay %s...", relayAddr)
		}
		conn, err := proxy.DialTLSWithOptionalProxy(relayAddr, proxyURL, tlsCfg, 10*time.Second)
		if err != nil {
			log.Printf("[connector] mTLS dial failed: %v (retry in %s)", err, backoff)
			select {
			case <-sigCtx.Done():
				break
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		log.Printf("[connector] outbound mTLS 1.3 tunnel established to %s", relayAddr)

		ycfg := yamux.DefaultConfig()
		ycfg.KeepAliveInterval = 15 * time.Second
		ysess, err := yamux.Server(conn, ycfg)
		if err != nil {
			_ = conn.Close()
			continue
		}
		touchTunnelReadyMarker()
		tunnelStop := make(chan struct{})
		go func() {
			tk := time.NewTicker(15 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-tunnelStop:
					return
				case <-sigCtx.Done():
					return
				case <-tk.C:
					if !ysess.IsClosed() {
						touchTunnelReadyMarker()
					}
				}
			}
		}()
		go func(s *yamux.Session, stop <-chan struct{}) {
			select {
			case <-stop:
				return
			case <-sigCtx.Done():
				log.Printf("[connector] SIGTERM received -> draining active sessions and sealing WORM recordings...")
				removeTunnelReadyMarker()
				rt.triggerShutdownKills()
				_ = s.Close()
			}
		}(ysess, tunnelStop)
		for {
			stream, err := ysess.Accept()
			if err != nil {
				log.Printf("[connector] tunnel closed: %v", err)
				break
			}
			rt.sessionWG.Add(1)
			go func(st net.Conn) {
				defer rt.sessionWG.Done()
				rt.handleStream(st)
			}(stream)
		}
		close(tunnelStop)
		removeTunnelReadyMarker()
		_ = ysess.Close()
	}
	rt.drainActiveSessions(15 * time.Second)
}

func validateJTIStorePath(jtiStorePath string, allowEphemeral bool) error {
	clean := filepath.Clean(strings.TrimSpace(jtiStorePath))
	if clean == "" || clean == "." {
		return errors.New("JTI replay store path cannot be empty")
	}
	if (clean == "/tmp" || strings.HasPrefix(clean, "/tmp/") || clean == "/var/tmp" || strings.HasPrefix(clean, "/var/tmp/")) && !allowEphemeral {
		return fmt.Errorf("JTI replay store %q cannot reside on ephemeral /tmp; set TG_CERT_STATE_DIR or TG_JTI_STORE_PATH to a persistent volume (or TG_ALLOW_EPHEMERAL_JTI=1 for local dev)", clean)
	}
	return nil
}

func (rt *Runtime) isRevokedLocked(jti, sessionKey string, now time.Time) bool {
	if exp, ok := rt.revokedJTIs[jti]; ok && now.Before(exp) {
		return true
	}
	if sessionKey != "" && sessionKey != jti {
		if exp, ok := rt.revokedJTIs[sessionKey]; ok && now.Before(exp) {
			return true
		}
	}
	return false
}

func (rt *Runtime) isRevoked(jti, sessionKey string) bool {
	now := time.Now().UTC()
	rt.sessMu.Lock()
	defer rt.sessMu.Unlock()
	return rt.isRevokedLocked(jti, sessionKey, now)
}

func (rt *Runtime) handleRevokeJTI(rawJTI string) {
	jti := strings.TrimSpace(rawJTI)
	if !grant.IsValidJTI(jti) {
		if jti != "" {
			log.Printf("[connector] ignoring invalid JTI in FrameTypeRevoke: %q", jti)
		}
		return
	}
	nowUTC := time.Now().UTC()
	var toKill []*liveSession
	prefix := jti + "_s_"
	rt.sessMu.Lock()
	if rt.revokedJTIs == nil {
		rt.revokedJTIs = make(map[string]time.Time)
	}
	for k, exp := range rt.revokedJTIs {
		if !nowUTC.Before(exp) {
			delete(rt.revokedJTIs, k)
		}
	}
	rt.revokedJTIs[jti] = nowUTC.Add(24 * time.Hour)
	for k, ls := range rt.activeSessions {
		if k == jti || strings.HasPrefix(k, prefix) {
			toKill = append(toKill, ls)
		}
	}
	rt.sessMu.Unlock()
	for _, ls := range toKill {
		if ls != nil && ls.triggerKill != nil {
			ls.triggerKill("admin_revoked")
		}
	}
}

func (rt *Runtime) extendSessionsForJTI(baseJTI string, newExp time.Time) int {
	if baseJTI == "" {
		return 0
	}
	prefix := baseJTI + "_s_"
	var targets []*liveSession
	rt.sessMu.Lock()
	for k, ls := range rt.activeSessions {
		if k == baseJTI || strings.HasPrefix(k, prefix) {
			targets = append(targets, ls)
		}
	}
	rt.sessMu.Unlock()
	extended := 0
	for _, ls := range targets {
		if ls != nil && ls.extendTTL != nil {
			ls.extendTTL(newExp)
			extended++
		}
	}
	return extended
}

func (rt *Runtime) fetchCredential(secretRef string) (*vault.TargetCredential, error) {
	vCtx, vCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer vCancel()
	return rt.vaultRouter.Fetch(vCtx, secretRef)
}

func (rt *Runtime) writeRecordingDLQ(jti, ext, stage string, err error) {
	if rt.recordingsDir == "" || !grant.IsValidJTI(jti) {
		return
	}
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	dlq, _ := json.MarshalIndent(map[string]any{
		"jti":           jti,
		"artifact":      jti + ext,
		"stage":         stage,
		"failed_at_utc": time.Now().UTC().Format(time.RFC3339),
		"error":         errMsg,
	}, "", "  ")
	if werr := os.WriteFile(filepath.Join(rt.recordingsDir, jti+ext+".upload-failed.json"), dlq, 0o600); werr != nil {
		log.Printf("[connector] ERROR: could not write DLQ metadata for %s%s: %v", jti, ext, werr)
	}
}

func (rt *Runtime) triggerShutdownKills() []*liveSession {
	rt.sessMu.Lock()
	rt.shuttingDown = true
	active := make([]*liveSession, 0, len(rt.activeSessions))
	for _, ls := range rt.activeSessions {
		active = append(active, ls)
	}
	rt.sessMu.Unlock()
	for _, ls := range active {
		if ls != nil && ls.triggerKill != nil {
			ls.triggerKill("connector_shutdown")
		}
	}
	return active
}

func (rt *Runtime) drainActiveSessions(timeout time.Duration) {
	active := rt.triggerShutdownKills()
	if len(active) > 0 {
		log.Printf("[connector] terminating and sealing %d active session(s) before exit...", len(active))
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for _, ls := range active {
		if ls == nil || ls.doneCh == nil {
			continue
		}
		select {
		case <-ls.doneCh:
		case <-deadline.C:
			log.Printf("[connector] warning: drain timeout (%s) reached while sealing active sessions", timeout)
			return
		}
	}
	wgDone := make(chan struct{})
	go func() {
		rt.sessionWG.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-deadline.C:
		log.Printf("[connector] warning: drain timeout (%s) reached while waiting for in-flight session WORM sealing", timeout)
	}
}

func sendSessionError(stream net.Conn, se grant.SessionError) {
	if b, err := json.Marshal(se); err == nil {
		_ = writeFrame(stream, grant.FrameTypeError, b)
	}
}

func (rt *Runtime) handleStream(stream net.Conn) {
	rt.sessionWG.Add(1)
	defer rt.sessionWG.Done()

	streamOwnedBySession := false
	defer func() {
		if !streamOwnedBySession {
			_ = stream.Close()
		}
	}()

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	ft, payload, err := readFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	// Handle out-of-band Relay kill broadcasts immediately (kills even 45s reconnect-parked sessions!).
	if ft == grant.FrameTypeRevoke {
		rt.handleRevokeJTI(string(payload))
		return
	}
	if ft != grant.FrameTypeData {
		return
	}
	var initMsg grant.SessionInit
	if err := json.Unmarshal(payload, &initMsg); err != nil {
		sendSessionError(stream, grant.SessionError{
			Code: "INVALID_INIT_PAYLOAD", Title: "Malformed session initialization",
			Detail: "Browser sent invalid JSON handshake payload.", Remediation: "Refresh the TimedGate workspace and relaunch the approved session.", Retryable: true,
		})
		return
	}
	if initMsg.StreamMode == "shadow" {
		if rt.handleShadowAttach(stream, initMsg) {
			streamOwnedBySession = true
		}
		return
	}
	if initMsg.Reconnect {
		if rt.handleReconnect(stream, initMsg) {
			streamOwnedBySession = true
		}
		return
	}

	// Atomically reserve concurrency slot BEFORE slow handshake I/O (eliminates TOCTOU capacity bypass!).
	rt.sessMu.Lock()
	atCap := rt.maxSessions > 0 && (len(rt.activeSessions)+rt.pendingSessions) >= rt.maxSessions
	if !atCap {
		rt.pendingSessions++
	}
	rt.sessMu.Unlock()
	if atCap {
		sendSessionError(stream, grant.SessionError{
			Code: "CONNECTOR_AT_CAPACITY", Title: "VPC Connector reached local concurrent session cap",
			Detail: fmt.Sprintf("This Connector host is already serving %d active sessions.", rt.maxSessions),
			Remediation: "Wait for an active session to finish, or deploy a second HA Connector replica in this pool for automatic round-robin failover.",
			Retryable: true,
		})
		return
	}
	pendingReleased := false
	releasePending := func() {
		if !pendingReleased {
			pendingReleased = true
			rt.sessMu.Lock()
			if rt.pendingSessions > 0 {
				rt.pendingSessions--
			}
			rt.sessMu.Unlock()
		}
	}
	defer releasePending()

	mode := strings.TrimSpace(initMsg.StreamMode)
	if mode != "" && mode != "guac" && mode != "cli_ssh" && mode != "cli_postgres" {
		sendSessionError(stream, grant.SessionError{
			Code: "INVALID_STREAM_MODE", Title: "Unsupported session stream mode",
			Detail: fmt.Sprintf("StreamMode %q is not supported.", mode),
			Remediation: "Upgrade your TimedGate CLI or refresh the browser console.", Retryable: false,
		})
		return
	}
	isCLIMode := mode == "cli_ssh" || mode == "cli_postgres"
	if !isCLIMode && strings.TrimSpace(initMsg.StreamID) != "" {
		sendSessionError(stream, grant.SessionError{
			Code: "INVALID_STREAM_ID", Title: "Unexpected CLI stream_id on browser session",
			Detail: "Browser Guacamole sessions require strict single-use grant JTI binding.",
			Remediation: "Launch browser sessions directly from the TimedGate web console.", Retryable: false,
		})
		return
	}

	var g *grant.GrantPayload
	var ttl time.Duration
	if isCLIMode {
		g, ttl, err = rt.verifier.VerifyCLISessionStream(initMsg.GrantRaw, initMsg.ApproverProof, initMsg.StreamID)
	} else {
		g, ttl, err = rt.verifier.VerifySessionGrant(initMsg.GrantRaw, initMsg.ApproverProof)
	}
	if err != nil {
		log.Printf("[connector] ZERO-TRUST GRANT REJECTED: %v", err)
		rem := "Request a fresh JIT approval from your Security Admin (each grant can only be initiated once within 5 minutes of approval)."
		if strings.Contains(err.Error(), "redeem_exp") || strings.Contains(err.Error(), "initiation window") {
			rem = "This approval's 5-minute launch window expired before connecting. Click 'Re-request' to get a fresh approval."
		} else if strings.Contains(err.Error(), "signature") || strings.Contains(err.Error(), "nonce") {
			rem = "Cryptographic IdP proof failed verification against your Organization's JWKS/BYO key. Check TG_IDP_ISSUER and host NTP clock."
		}
		sendSessionError(stream, grant.SessionError{
			Code: "GRANT_REJECTED", Title: "Access grant rejected by VPC Connector",
			Detail: err.Error(), Remediation: rem, Retryable: false,
		})
		return
	}

	// Enforce strict signed-protocol <-> StreamMode binding BEFORE dialing targetConn (defeats cross-protocol credential confusion!).
	if (mode == "cli_postgres" && g.Protocol != "postgres") ||
		(mode == "cli_ssh" && g.Protocol != "ssh") ||
		(g.Protocol == "postgres" && mode != "" && mode != "cli_postgres") {
		sendSessionError(stream, grant.SessionError{
			Code: "PROTOCOL_MODE_MISMATCH", Title: "Stream mode does not match signed grant protocol",
			Detail: fmt.Sprintf("Grant authorizes protocol %q, which cannot be opened in mode %q.", g.Protocol, mode),
			Remediation: "Use `tg db` for PostgreSQL grants, `tg ssh` for SSH CLI grants, or browser launch for RDP/SSH.",
			Retryable: false,
		})
		return
	}

	sessionKey := g.JTI
	if isCLIMode && strings.TrimSpace(initMsg.StreamID) != "" {
		sessionKey = strings.TrimSpace(initMsg.StreamID)
	}
	if rt.isRevoked(g.JTI, sessionKey) {
		log.Printf("[connector] GRANT REVOKED BEFORE DIAL: jti=%s stream=%s", g.JTI, sessionKey)
		sendSessionError(stream, grant.SessionError{
			Code: "SESSION_REVOKED", Title: "Session revoked by administrator",
			Detail:      "This access grant was revoked by an administrator before connecting.",
			Remediation: "Contact your Organization Security Admin.", Retryable: false,
		})
		return
	}
	sessionStart := time.Now()
	log.Printf("[connector] GRANT VERIFIED: jti=%s stream=%s proto=%s target=%s:%d ttl=%s",
		g.JTI, sessionKey, g.Protocol, g.TargetHost, g.TargetPort, ttl.Round(time.Second))

	// SSRF-hardened target dial (blocks loopback, IMDS IPv4/IPv6, and non-allowlisted CIDRs)
	dialer := grant.NewSSRFGuardedDialer(rt.allowedCIDRs)
	dialer.Timeout = 10 * time.Second
	targetConn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(g.TargetHost, strconv.Itoa(g.TargetPort)))
	if err != nil {
		log.Printf("[connector] SSRF/target dial failed: %v", err)
		code := "TARGET_UNREACHABLE"
		detail := "Connector could not establish TCP connectivity to the authorized VPC target."
		rem := fmt.Sprintf("Verify target port %d is reachable and its VPC Security Group allows inbound %s from the Connector subnet.", g.TargetPort, strings.ToUpper(g.Protocol))
		if strings.Contains(err.Error(), "CIDR") || strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "link-local") || strings.Contains(err.Error(), "loopback") {
			code = "TARGET_BLOCKED_BY_CIDR_POLICY"
			detail = "Target address is outside the Connector's allowed private CIDR policy."
			rem = "Ask your Security Admin to add the target's private subnet to TG_ALLOWED_CIDRS on the VPC Connector."
		}
		sendSessionError(stream, grant.SessionError{
			Code: code, Title: "Cannot reach target server inside VPC",
			Detail: detail, Remediation: rem, Retryable: true,
		})
		return
	}

	if mode == "cli_postgres" || g.Protocol == "postgres" {
		rt.handlePostgresProxyWithFlags(stream, g, sessionKey, ttl, targetConn, releasePending, initMsg.Flags)
		return
	}
	if mode == "cli_ssh" {
		rt.handleCLISSH(stream, g, sessionKey, ttl, targetConn, releasePending)
		return
	}

	// Resolve expected guacd IP(s) FIRST (fail-closed if guacd cannot be resolved!).
	allowedGuacdIPs := make(map[string]bool)
	if gHost, _, serr := net.SplitHostPort(rt.guacdAddr); serr == nil && gHost != "" {
		if ip := net.ParseIP(gHost); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			allowedGuacdIPs[ip.String()] = true
		} else if ips, lerr := net.LookupIP(gHost); lerr == nil && len(ips) > 0 {
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					ip = v4
				}
				allowedGuacdIPs[ip.String()] = true
			}
		}
	}
	if len(allowedGuacdIPs) == 0 {
		_ = targetConn.Close()
		sendSessionError(stream, grant.SessionError{
			Code: "GUACD_UNAVAILABLE", Title: "Internal protocol engine (guacd) unreachable",
			Detail: "Connector could not resolve its isolated guacd sidecar.",
			Remediation: "Run `docker compose ps guacd` and `docker compose exec connector /connector doctor` on the VPC host.",
			Retryable: true,
		})
		return
	}

	// Bind ephemeral guacd bridge strictly to BRIDGE_LISTEN_IP or the exact local interface IP used to reach guacd
	// (preventing exposure on vpc_egress when multi-homed across guacd_isolated + vpc_egress).
	listenHost := rt.bridgeListenIP
	if listenHost == "" {
		if uConn, uerr := net.Dial("udp", rt.guacdAddr); uerr == nil {
			if ua, ok := uConn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && !ua.IP.IsUnspecified() {
				listenHost = ua.IP.String()
			}
			_ = uConn.Close()
		}
	}
	listenAddr := "127.0.0.1:0"
	if listenHost != "" {
		listenAddr = net.JoinHostPort(listenHost, "0")
	}
	bridgeLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Printf("[connector] fail-closed: could not bind guacd bridge on %s: %v", listenAddr, err)
		_ = targetConn.Close()
		sendSessionError(stream, grant.SessionError{
			Code: "BRIDGE_BIND_FAILED", Title: "Internal session bridge failed to bind",
			Detail:      "Connector refused to bind ephemeral bridge on an unintended network interface.",
			Remediation: "Verify BRIDGE_LISTEN_IP matches the Connector's guacd network interface.",
			Retryable:   true,
		})
		return
	}
	bridgePort := bridgeLn.Addr().(*net.TCPAddr).Port

	// Hard local monotonic kill timer with live +30m ExtensionGrant & MaxIdleSec support
	killCh := make(chan struct{})
	var killOnce sync.Once
	var termMu sync.Mutex
	termReason := "normal"
	triggerKill := func(reason string) {
		killOnce.Do(func() {
			termMu.Lock()
			switch reason {
			case "monotonic_ttl_expired":
				termReason = "hard_ttl_kill"
			case "admin_revoked":
				termReason = "admin_revoked"
			case "ips_auto_kill":
				termReason = "ips_auto_kill"
			case "connector_shutdown":
				termReason = "connector_shutdown"
			case "reconnect_hold_expired", "idle_timeout":
				termReason = "idle_timeout"
			default:
				termReason = "normal"
			}
			termMu.Unlock()
			log.Printf("[connector] HARD KILL (%s) jti=%s -> closing bridgeLn & targetConn", reason, g.JTI)
			_ = bridgeLn.Close()
			_ = targetConn.Close()
			close(killCh)
		})
	}
	var timerMu sync.Mutex
	timer := time.AfterFunc(ttl, func() { triggerKill("monotonic_ttl_expired") })
	defer timer.Stop()
	extendTTL := func(newExp time.Time) {
		timerMu.Lock()
		defer timerMu.Unlock()
		d := time.Until(newExp)
		if d < 0 {
			d = 0
		}
		timer.Reset(d)
	}

	var idleTimer *time.Timer
	var idleDur time.Duration
	if g.MaxIdleSec >= 60 {
		idleDur = time.Duration(g.MaxIdleSec) * time.Second
		idleTimer = time.AfterFunc(idleDur, func() { triggerKill("idle_timeout") })
		defer idleTimer.Stop()
	}

	// External Vault / Ephemeral OpenSSH CA fetch -> in-memory credential injection -> immediate Zeroize()
	cred, err := rt.fetchCredential(g.SecretRef)
	if err != nil {
		sendSessionError(stream, grant.SessionError{
			Code:        "VAULT_FETCH_FAILED",
			Title:       "External vault credential lookup failed",
			Detail:      "Connector could not retrieve target credentials from the configured VPC secret store (detailed reason logged locally on Connector).",
			Remediation: "Verify the secret path, vault allowlist env vars (TG_VAULT_PREFIX / TG_AZ_ALLOWED_VAULTS / TG_GCP_ALLOWED_PROJECTS / TG_1P_ALLOWED_VAULTS), and Connector IAM/vault credentials.",
			Retryable:   true,
		})
		triggerKill("vault_fetch_failed")
		log.Printf("[connector] vault fetch failed (%s): %v", g.SecretRef, err)
		return
	}
	defer cred.Zeroize()

	var upSSHForBridge *ssh.Client
	var loopbackUser string
	var loopbackPass string
	guacGrantView := g
	if g.Protocol == "ssh" && (cred.UseSSHCA || strings.HasPrefix(g.SecretRef, "ssh-ca://")) {
		upSSH, uerr := rt.dialUpstreamSSH(targetConn, g, cred, ttl)
		if uerr != nil {
			cred.Zeroize()
			sendSessionError(stream, grant.SessionError{
				Code: "SSH_CA_HANDSHAKE_FAILED", Title: "Ephemeral OpenSSH Certificate handshake failed",
				Detail: uerr.Error(),
				Remediation: "Add `/connector ssh-ca-pubkey` output to `/etc/ssh/timedgate_ca.pub` and set `TrustedUserCAKeys /etc/ssh/timedgate_ca.pub` in target sshd_config.",
				Retryable: true,
			})
			triggerKill("ssh_ca_failed")
			return
		}
		var randPass [32]byte
		if _, rerr := rand.Read(randPass[:]); rerr != nil {
			_ = upSSH.Close()
			cred.Zeroize()
			sendSessionError(stream, grant.SessionError{
				Code: "SSH_CA_HANDSHAKE_FAILED", Title: "Failed to generate ephemeral bridge credential",
				Detail:      "CSPRNG failure while initializing SSH CA bridge.",
				Remediation: "Check host entropy source and retry.",
				Retryable:   true,
			})
			triggerKill("ssh_ca_rand_failed")
			return
		}
		loopbackPass = hex.EncodeToString(randPass[:])
		clear(randPass[:])
		loopbackUser = string(cred.Username)
		upSSHForBridge = upSSH
		gCopy := *g
		gCopy.CertFingerprint = "" // Upstream host key already verified by dialUpstreamSSH
		guacGrantView = &gCopy
		cred.Password = []byte(loopbackPass)
	}

	bridgeDone := make(chan struct{})
	go func(bridgeUser, bridgePass string) {
		defer close(bridgeDone)
		defer bridgeLn.Close()
		defer targetConn.Close()
		deadline := time.Now().Add(15 * time.Second)
		_ = bridgeLn.(*net.TCPListener).SetDeadline(deadline)
		var gConn net.Conn
		for {
			c, aerr := bridgeLn.Accept()
			if aerr != nil {
				if upSSHForBridge != nil {
					_ = upSSHForBridge.Close()
				}
				return
			}
			peerOK := false
			if peerHost, _, perr := net.SplitHostPort(c.RemoteAddr().String()); perr == nil {
				if pip := net.ParseIP(peerHost); pip != nil {
					if v4 := pip.To4(); v4 != nil {
						pip = v4
					}
					peerOK = allowedGuacdIPs[pip.String()]
				}
			}
			if !peerOK {
				log.Printf("[connector] BLOCKED unauthorized bridge connection from %s (expected guacd)", c.RemoteAddr())
				_ = c.Close()
				continue
			}
			gConn = c
			break
		}
		defer gConn.Close()
		_ = bridgeLn.Close()
		if upSSHForBridge != nil {
			_ = sshca.BridgeSSHProxyWithOptions(gConn, upSSHForBridge, sshca.ProxyOptions{
				ExpectedDownstreamUser: bridgeUser,
				ExpectedPassword:       bridgePass,
				KillCh:                 killCh,
			})
			return
		}
		go func() { <-killCh; _ = gConn.Close() }()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = io.Copy(targetConn, gConn); _ = targetConn.Close() }()
		go func() { defer wg.Done(); _, _ = io.Copy(gConn, targetConn); _ = gConn.Close() }()
		wg.Wait()
	}(loopbackUser, loopbackPass)
	loopbackPass = ""

	guacdConn, err := net.DialTimeout("tcp", rt.guacdAddr, 5*time.Second)
	if err != nil {
		cred.Zeroize()
		if upSSHForBridge != nil {
			_ = upSSHForBridge.Close()
		}
		sendSessionError(stream, grant.SessionError{
			Code: "GUACD_UNAVAILABLE", Title: "Internal protocol engine (guacd) unreachable",
			Detail: "Connector could not reach its air-gapped guacd sidecar on :4822.",
			Remediation: "Run `docker compose ps guacd` and `docker compose exec connector /connector doctor` on the VPC host.",
			Retryable: true,
		})
		triggerKill("guacd_dial_failed")
		return
	}
	defer guacdConn.Close()

	guacReader := bufio.NewReaderSize(guacdConn, 64*1024)
	err = rt.performGuacdHandshake(guacdConn, guacReader, guacGrantView, cred, bridgePort, initMsg)
	cred.Zeroize() // Wipe secret bytes from RAM immediately after handshake!
	if err != nil {
		sendSessionError(stream, grant.SessionError{
			Code: "TARGET_HANDSHAKE_FAILED", Title: "Protocol handshake with target server failed",
			Detail: err.Error(),
			Remediation: "Verify vault username/password or SSH private key matches the target host, NLA is enabled (RDP), and TLS cert fingerprint matches.",
			Retryable: true,
		})
		triggerKill("guacd_handshake_failed")
		log.Printf("[connector] guacd handshake failed: %v", err)
		return
	}

	// Streaming recording tee: when BYO S3 is enabled, stream directly via S3 WORM Multipart (8 MiB flat RAM);
	// otherwise stage locally on tmpfs for dev/offline inspection.
	var recFile *os.File
	var recHash hash.Hash = sha256.New()
	var s3Multipart *recording.MultipartWriter
	var recWriter io.Writer
	if rt.s3Uploader != nil {
		s3Key := fmt.Sprintf("sessions/%s/%s.guac", g.OrgID, g.JTI)
		s3Multipart = rt.s3Uploader.NewMultipartWriter(context.Background(), s3Key)
		recWriter = io.MultiWriter(s3Multipart, recHash)
	} else {
		recFile, recHash, err = rt.openRecording(g.JTI)
		if err != nil {
			log.Printf("[connector] recording open failed (%s): %v", rt.recordingsDir, err)
			sendSessionError(stream, grant.SessionError{
				Code: "RECORDING_INIT_FAILED", Title: "Fail-closed: audit recording storage unavailable",
				Detail: "TimedGate blocks sessions when immutable recording cannot initialize.",
				Remediation: "Ensure RECORDINGS_DIR tmpfs is mounted writable (uid=65532,gid=1000) and run `/connector doctor`.",
				Retryable: false,
			})
			triggerKill("recording_open_failed")
			return
		}
		recWriter = io.MultiWriter(recFile, recHash)
	}

	grantDigestB64, _, _ := grant.DigestB64URL(initMsg.GrantRaw)
	proofBytes, _ := json.Marshal(initMsg.ApproverProof)
	ls := &liveSession{
		jti:         g.JTI,
		isGuac:      true,
		grantMeta:   g,
		grantDigest: grantDigestB64,
		proofHash:   sha256.Sum256(proofBytes),
		killCh:      killCh,
		triggerKill: triggerKill,
		extendTTL:   extendTTL,
		curStream:   stream,
		attachCh:    make(chan net.Conn),
		doneCh:      make(chan struct{}),
	}
	nowUTC := time.Now().UTC()
	rt.sessMu.Lock()
	revoked := rt.isRevokedLocked(g.JTI, g.JTI, nowUTC)
	shuttingDown := rt.shuttingDown
	if !revoked && !shuttingDown {
		rt.activeSessions[g.JTI] = ls
	}
	rt.sessMu.Unlock()
	releasePending()
	if revoked || shuttingDown {
		if revoked {
			log.Printf("[connector] GRANT REVOKED DURING HANDSHAKE: jti=%s", g.JTI)
			sendSessionError(stream, grant.SessionError{
				Code: "SESSION_REVOKED", Title: "Session revoked by administrator",
				Detail:      "This access grant was revoked by an administrator during session setup.",
				Remediation: "Contact your Organization Security Admin.", Retryable: false,
			})
		} else {
			log.Printf("[connector] CONNECTOR SHUTTING DOWN DURING HANDSHAKE: jti=%s", g.JTI)
		}
		if s3Multipart != nil {
			_, _ = s3Multipart.Close()
		}
		if recFile != nil {
			_ = recFile.Close()
			_ = os.Remove(filepath.Join(rt.recordingsDir, g.JTI+".guac"))
		}
		if revoked {
			triggerKill("admin_revoked")
		} else {
			triggerKill("connector_shutdown")
		}
		<-bridgeDone
		return
	}

	go rt.reportSessionEvent("started", g, "", "", 0, "", "", "")

	defer func() {
		defer close(ls.doneCh)
		rt.sessMu.Lock()
		delete(rt.activeSessions, g.JTI)
		rt.sessMu.Unlock()
		ls.closeAllObservers()
		s3MultipartOK := true
		var recBytes int64
		if s3Multipart != nil {
			recBytes = s3Multipart.BytesWritten()
			if shaHex, err := s3Multipart.Close(); err != nil {
				s3MultipartOK = false
				log.Printf("[connector] S3 WORM multipart seal failed jti=%s: %v", g.JTI, err)
				dlq, _ := json.MarshalIndent(map[string]any{
					"jti": g.JTI, "bucket": rt.s3Uploader.Bucket,
					"failed_at_utc": time.Now().UTC().Format(time.RFC3339), "error": err.Error(),
				}, "", "  ")
				_ = os.WriteFile(filepath.Join(rt.recordingsDir, g.JTI+".guac.upload-failed.json"), dlq, 0o600)
			} else {
				log.Printf("[connector] S3 WORM multipart sealed jti=%s parts=%d bytes=%d sha256=%s", g.JTI, s3Multipart.PartsUploaded(), recBytes, shaHex[:12])
			}
		}
		if recFile != nil {
			if st, err := recFile.Stat(); err == nil {
				recBytes = st.Size()
			}
			_ = recFile.Close()
		}
		shaHex := hex.EncodeToString(recHash.Sum(nil))
		rt.sealManifest(g, recHash)
		var tsSample string
		if g.Protocol == "ssh" {
			tsSample = rt.harvestSafeTypescript(g.JTI)
		}
		uploadedBucket, uploadedKey := rt.uploadArtifactsToS3(g, s3MultipartOK)
		termMu.Lock()
		tr := termReason
		termMu.Unlock()
		rt.reportSessionEvent("ended", g, tr, shaHex, recBytes, tsSample, uploadedBucket, uploadedKey)
	}()

	var guacdWriteMu sync.Mutex
	writeGuacd := func(b []byte) error {
		guacdWriteMu.Lock()
		defer guacdWriteMu.Unlock()
		_, werr := guacdConn.Write(b)
		return werr
	}

	go func() {
		<-killCh
		_ = writeGuacd([]byte("10.disconnect;"))
		_ = guacdConn.Close()
		ls.closeStreamOnKill()
	}()

	var watcher livewatch.LineWatcher
	liveAlertsSent := 0
	allowPaste := g.ClipboardPolicy == "paste_only" || g.ClipboardPolicy == "paste_in_only" || g.ClipboardPolicy == "bidirectional"
	allowCopyOut := g.ClipboardPolicy == "bidirectional"
	clientFilter := &guacfilter.StreamFilter{
		AllowPaste: allowPaste,
	}
	var wg sync.WaitGroup
	wg.Add(2)

	// Browser/Relay -> guacd (handles REVOKE, live +30m EXTEND, 45s Wi-Fi reconnect hold,
	// strict Guacamole opcode firewall, MaxIdleSec reset, and bypass-proof SSH livewatch!)
	go func() {
		defer wg.Done()
		cur := stream
		defer func() {
			if cur != nil {
				_ = cur.Close()
			}
		}()
		for {
			ftype, data, err := readFrame(cur)
			if err != nil {
				select {
				case <-killCh:
					_ = cur.Close()
					cur = nil
					return
				default:
				}
				// Wi-Fi drop resilience: park live guacd session for reconnectHold (default 45s, capped by hard TTL!)
				ls.streamMu.Lock()
				if ls.curStream == cur {
					ls.curStream = nil
				}
				ls.streamMu.Unlock()
				_ = cur.Close()
				cur = nil
				if rt.reconnectHold <= 0 {
					triggerKill("stream_closed")
					return
				}
				log.Printf("[connector] browser stream dropped jti=%s -> holding live session for %s", g.JTI, rt.reconnectHold)
				holdTimer := time.NewTimer(rt.reconnectHold)
				select {
				case <-killCh:
					holdTimer.Stop()
					return
				case newStream := <-ls.attachCh:
					holdTimer.Stop()
					if !ls.acceptAttachedStream(newStream) {
						return
					}
					clientFilter.Reset()
					cur = newStream
					log.Printf("[connector] RECONNECT SUCCEEDED jti=%s -> resumed live session without dropping target!", g.JTI)
					continue
				case <-holdTimer.C:
					triggerKill("reconnect_hold_expired")
					return
				}
			}
			switch ftype {
			case grant.FrameTypeRevoke:
				triggerKill("admin_revoked")
				return
			case grant.FrameTypeExtend:
				var extMsg struct {
					GrantRaw      json.RawMessage     `json:"grant_raw"`
					ApproverProof grant.ApproverProof `json:"approver_proof"`
				}
				if json.Unmarshal(data, &extMsg) == nil {
					if newExp, err := rt.verifier.VerifyExtensionGrantWithQuorum(extMsg.GrantRaw, extMsg.ApproverProof, g.JTI, sessionStart, g.ContractorEmail, g.RequiredApprovals); err == nil {
						rt.extendSessionsForJTI(g.JTI, newExp)
						log.Printf("[connector] LIVE +EXTEND VERIFIED: jti=%s new_exp=%s", g.JTI, newExp.UTC().Format(time.RFC3339))
					} else {
						log.Printf("[connector] LIVE +EXTEND REJECTED jti=%s: %v", g.JTI, err)
					}
				}
			case grant.FrameTypeData:
				if idleTimer != nil && idleDur > 0 {
					idleTimer.Reset(idleDur)
				}
				events, ferr := clientFilter.Feed(data)
				if ferr != nil {
					log.Printf("[connector] guacfilter dropped malformed browser stream jti=%s: %v", g.JTI, ferr)
					triggerKill("malformed_guac_input")
					return
				}
				ipsAutoKill := g.AutoKillCritical || os.Getenv("TG_IPS_AUTO_KILL") == "1"
				for _, ev := range events {
					if g.Protocol == "ssh" {
						var triggered *livewatch.Alert
						if ev.HasKeyEvent {
							if alert := watcher.FeedKeysymEvent(ev.Keysym, ev.KeyPressed); alert != nil {
								log.Printf("[connector] LIVE SSH RISK ALERT jti=%s severity=%s rule=%s snippet=%q",
									g.JTI, alert.Severity, alert.RuleID, alert.Snippet)
								triggered = alert
							}
						}
						if len(ev.PasteDelta) > 0 {
							if alert := watcher.FeedPasteDelta(ev.PasteDelta); alert != nil {
								log.Printf("[connector] LIVE SSH PASTE RISK ALERT jti=%s severity=%s rule=%s snippet=%q",
									g.JTI, alert.Severity, alert.RuleID, alert.Snippet)
								triggered = alert
							}
						}
						if triggered != nil {
							if liveAlertsSent < 5 {
								liveAlertsSent++
								aCopy := *triggered
								go rt.reportLiveAlert(g, &aCopy)
							}
							if ipsAutoKill && triggered.Severity == "CRITICAL" {
								log.Printf("[connector] ACTIVE SSH IPS CIRCUIT BREAKER (<5ms) jti=%s rule=%s -> severing targetConn BEFORE execution!", g.JTI, triggered.RuleID)
								ls.sendSessionError(grant.SessionError{
									Code:        "POLICY_IPS_AUTO_KILL",
									Title:       "Session terminated by Active SSH IPS",
									Detail:      fmt.Sprintf("Critical command policy (%s) intercepted before execution.", triggered.RuleID),
									Remediation: "Contact your Organization Security Admin if this maintenance command requires explicit authorization.",
									Retryable:   false,
								})
								triggerKill("ips_auto_kill")
								return
							}
						}
					}
					if ev.Opcode == "disconnect" {
						_ = writeGuacd(ev.Raw)
						triggerKill("client_disconnect")
						return
					}
					if err := writeGuacd(ev.Raw); err != nil {
						triggerKill("guacd_write_err")
						return
					}
				}
			}
		}
	}()

	// guacd -> Relay + immutable streaming .guac SHA-256 tee (with stateful server->browser DLP stream filter!)
	serverFilter := &guacfilter.ServerStreamFilter{AllowCopyOut: allowCopyOut}
	go func() {
		defer wg.Done()
		for {
			instr, err := readGuacInstruction(guacReader)
			if err != nil {
				triggerKill("guacd_eof")
				return
			}
			allowed, rejectAck := serverFilter.AllowWithAck(instr)
			if !allowed {
				if len(rejectAck) > 0 {
					_ = writeGuacd(rejectAck)
				}
				continue
			}
			if _, werr := recWriter.Write(instr); werr != nil {
				log.Printf("[connector] recording write failure (fail-closed) jti=%s: %v", g.JTI, werr)
				triggerKill("recording_write_err")
				return
			}
			_ = ls.writeStreamFrame(grant.FrameTypeData, instr)
			ls.recordDisplayFrame(instr)
		}
	}()

	wg.Wait()
	<-bridgeDone
}

// handleReconnect cryptographically reattaches a browser stream after a transient Wi-Fi drop
// ONLY if the session is actively parked (curStream == nil), not revoked, and grant digest + proof match.
// Returns true if stream ownership was transferred to the live session loop (caller must NOT close stream).
func (rt *Runtime) handleReconnect(stream net.Conn, initMsg grant.SessionInit) bool {
	if rt.reconnectHold <= 0 {
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_DISABLED", Title: "Session reconnect is disabled",
			Detail:      "Reconnect hold is disabled on this Connector.",
			Remediation: "Launch a fresh approved session from TimedGate.", Retryable: false,
		})
		return false
	}
	var gp grant.GrantPayload
	if err := json.Unmarshal(initMsg.GrantRaw, &gp); err != nil || gp.JTI == "" {
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_INVALID", Title: "Invalid reconnect payload",
			Detail: "Missing session JTI on reconnect.", Remediation: "Relaunch the session from TimedGate.", Retryable: false,
		})
		return false
	}
	digestB64, _, err := grant.DigestB64URL(initMsg.GrantRaw)
	if err != nil {
		return false
	}
	proofBytes, _ := json.Marshal(initMsg.ApproverProof)
	gotProofHash := sha256.Sum256(proofBytes)
	rt.sessMu.Lock()
	if exp, revoked := rt.revokedJTIs[gp.JTI]; revoked && time.Now().UTC().Before(exp) {
		rt.sessMu.Unlock()
		sendSessionError(stream, grant.SessionError{
			Code: "SESSION_REVOKED", Title: "Session revoked by administrator",
			Detail: "This session was terminated by an administrator and cannot be reattached.",
			Remediation: "Contact your Organization Security Admin.", Retryable: false,
		})
		return false
	}
	ls, ok := rt.activeSessions[gp.JTI]
	rt.sessMu.Unlock()
	if !ok || !ls.isGuac || ls.attachCh == nil || ls.grantDigest != digestB64 || ls.proofHash != gotProofHash {
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_EXPIRED", Title: "Previous session already closed or expired",
			Detail: "The 45-second reconnect window ended or the grant digest did not match.",
			Remediation: "Request a fresh JIT approval from your Security Admin.", Retryable: false,
		})
		return false
	}
	// If the previous stream is still half-open during a browser Cmd+R refresh or Wi-Fi network handoff,
	// close the stale stream so the session loop parks cleanly and immediately accepts this verified stream!
	// (Pre-hijacking is already blocked at Relay via WSSTicket GrantJTI + ContractorID binding and here via grantDigest + proofHash.)
	ls.streamMu.Lock()
	if ls.streamClosed {
		ls.streamMu.Unlock()
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_EXPIRED", Title: "Session terminated during reconnect",
			Detail: "Session was revoked or reached TTL before reconnect completed.",
			Remediation: "Request a fresh JIT approval if additional work is needed.", Retryable: false,
		})
		return false
	}
	oldStream := ls.curStream
	ls.streamMu.Unlock()
	if oldStream != nil {
		_ = oldStream.Close()
	}
	// Hand stream ownership immediately over unbuffered attachCh (rendezvous with parked session loop).
	attachTimer := time.NewTimer(2 * time.Second)
	defer attachTimer.Stop()
	select {
	case ls.attachCh <- stream:
		return true
	case <-ls.killCh:
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_EXPIRED", Title: "Session terminated during reconnect",
			Detail: "Session was revoked or reached TTL before reconnect completed.",
			Remediation: "Request a fresh JIT approval if additional work is needed.", Retryable: false,
		})
		return false
	case <-attachTimer.C:
		sendSessionError(stream, grant.SessionError{
			Code: "RECONNECT_EXPIRED", Title: "Reconnect timed out",
			Detail: "Active session did not accept reattachment within 2 seconds.",
			Remediation: "Refresh the TimedGate workspace and relaunch the session.", Retryable: true,
		})
		return false
	}
}

func buildGuacNonSecretParams(g *grant.GrantPayload, username []byte, bridgeHost string, bridgePort int, tsDir string) map[string]string {
	user := string(username)
	domain := ""
	// Active Directory RDP support: split DOMAIN\svc-user cleanly into domain + username for FreeRDP NLA.
	if g.Protocol == "rdp" {
		if idx := strings.IndexByte(user, '\\'); idx > 0 && idx < len(user)-1 {
			domain = user[:idx]
			user = user[idx+1:]
		}
	}
	params := map[string]string{
		"hostname":         bridgeHost,
		"port":             strconv.Itoa(bridgePort),
		"username":         user,
		"domain":           domain,
		"disable-copy":     strconv.FormatBool(g.ClipboardPolicy != "bidirectional"),
		// Fail closed on clipboard paste: ONLY enable paste when explicitly set to paste_only / paste_in_only / bidirectional.
		"disable-paste":    strconv.FormatBool(g.ClipboardPolicy != "paste_only" && g.ClipboardPolicy != "paste_in_only" && g.ClipboardPolicy != "bidirectional"),
		"enable-drive":     "false",
		"enable-sftp":      "false",
		"enable-printing":  "false",
		"disable-download": "true",
		"disable-upload":   "true",
		"enable-wallpaper": "false",
		"enable-theming":   "false",
		"security":         "any", // Negotiates NLA first on Windows Server, falls back cleanly to TLS/xrdp
		"resize-method":    "display-update",
		"typescript-path":  tsDir,
		"typescript-name":  g.JTI,
	}
	if g.CertFingerprint != "" {
		if g.Protocol == "ssh" {
			params["host-key"] = normalizeSSHHostKey(g.CertFingerprint)
		} else {
			params["cert-fingerprints"] = g.CertFingerprint
			params["ignore-cert"] = "false"
		}
	} else {
		params["ignore-cert"] = "true"
	}
	return params
}

func buildGuacConnectParams(g *grant.GrantPayload, cred *vault.TargetCredential, bridgeHost string, bridgePort int, tsDir string) map[string]string {
	params := buildGuacNonSecretParams(g, cred.Username, bridgeHost, bridgePort, tsDir)
	params["password"] = string(cred.Password)
	params["private-key"] = string(cred.PrivateKey)
	params["passphrase"] = string(cred.Passphrase)
	return params
}

// normalizeSSHHostKey strips any leading known_hosts hostname/IP field (e.g. "10.20.4.25 ssh-ed25519 AAAAC3...")
// so guacd verifies the raw OpenSSH public key without failing hostname comparison against the local "connector" bridge.
func normalizeSSHHostKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 {
		first := fields[0]
		if !strings.HasPrefix(first, "ssh-") && !strings.HasPrefix(first, "ecdsa-") && !strings.HasPrefix(first, "sk-") {
			if strings.HasPrefix(fields[1], "ssh-") || strings.HasPrefix(fields[1], "ecdsa-") || strings.HasPrefix(fields[1], "sk-") {
				return strings.Join(fields[1:], " ")
			}
		}
	}
	return trimmed
}

func (rt *Runtime) performGuacdHandshake(conn net.Conn, r *bufio.Reader, g *grant.GrantPayload, cred *vault.TargetCredential, bridgePort int, init grant.SessionInit) error {
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.Write(encodeGuac("select", g.Protocol)); err != nil {
		return err
	}
	argsInstr, err := readGuacInstruction(r)
	if err != nil {
		return err
	}
	argsList, err := parseGuacElements(argsInstr)
	if err != nil || len(argsList) < 2 || argsList[0] != "args" {
		return fmt.Errorf("unexpected guacd args: %s", string(argsInstr))
	}
	w, h, dpi := guacfilter.ClampDisplay(init.Width, init.Height, init.DPI)
	_, _ = conn.Write(encodeGuac("size", strconv.Itoa(w), strconv.Itoa(h), strconv.Itoa(dpi)))
	_, _ = conn.Write(encodeGuac("audio"))
	_, _ = conn.Write(encodeGuac("video"))
	_, _ = conn.Write(encodeGuac("image", "image/png", "image/jpeg", "image/webp"))

	params := buildGuacNonSecretParams(g, cred.Username, rt.bridgeHost, bridgePort, rt.tsDir)
	if g.Protocol == "rdp" && g.CertFingerprint == "" {
		log.Printf("[connector] note: RDP target %s has no pinned cert_fingerprint; using ignore-cert=true", g.TargetHost)
	}

	// Encode secret fields directly from cred's mutable byte slices without allocating immutable Go strings!
	connectElems := make([][]byte, 0, len(argsList))
	connectElems = append(connectElems, []byte("connect"))
	startIdx := 1
	if strings.HasPrefix(argsList[1], "VERSION_") {
		connectElems = append(connectElems, []byte(argsList[1]))
		startIdx = 2
	}
	for _, name := range argsList[startIdx:] {
		switch name {
		case "password":
			connectElems = append(connectElems, cred.Password)
		case "private-key":
			connectElems = append(connectElems, cred.PrivateKey)
		case "passphrase":
			connectElems = append(connectElems, cred.Passphrase)
		default:
			connectElems = append(connectElems, []byte(params[name]))
		}
	}
	connectFrame := encodeGuacBytes(connectElems)
	_, err = conn.Write(connectFrame)
	clear(connectFrame)
	clear(connectElems)
	if err != nil {
		return err
	}
	readyInstr, err := readGuacInstruction(r)
	if err != nil || !strings.Contains(string(readyInstr), ".ready,") {
		return fmt.Errorf("guacd rejected connect: %s", string(readyInstr))
	}
	return nil
}

func (rt *Runtime) openRecording(jti string) (*os.File, hash.Hash, error) {
	if !grant.IsValidJTI(jti) {
		return nil, nil, fmt.Errorf("invalid recording jti %q", jti)
	}
	f, err := os.OpenFile(filepath.Join(rt.recordingsDir, jti+".guac"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	return f, sha256.New(), err
}

func (rt *Runtime) sealManifest(g *grant.GrantPayload, h hash.Hash) {
	if !grant.IsValidJTI(g.JTI) {
		return
	}
	b, _ := json.MarshalIndent(map[string]any{
		"jti": g.JTI, "protocol": g.Protocol, "target": fmt.Sprintf("%s:%d", g.TargetHost, g.TargetPort),
		"sealed_at_utc": time.Now().UTC().Format(time.RFC3339), "sha256": hex.EncodeToString(h.Sum(nil)),
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(rt.recordingsDir, g.JTI+".sha256.json"), b, 0o600); err != nil {
		log.Printf("[connector] ERROR: failed to write recording manifest %s.sha256.json: %v", g.JTI, err)
	}
}

func (rt *Runtime) reportSessionEvent(event string, g *grant.GrantPayload, reason, shaHex string, recBytes int64, tsSample, uploadedBucket, uploadedKey string) {
	if rt.apiBaseURL == "" {
		return
	}
	var certPEM string
	if rt.clientCertPEM != nil {
		certPEM = string(rt.clientCertPEM())
	}
	bucket := uploadedBucket
	s3Key := uploadedKey
	body, _ := json.Marshal(map[string]any{
		"client_cert_pem":    certPEM,
		"conn_id":            rt.connID,
		"event":              event,
		"org_id":             g.OrgID,
		"jti":                g.JTI,
		"contractor_email":   g.ContractorEmail,
		"target_name":        g.TargetHost,
		"protocol":           g.Protocol,
		"relay_region":       rt.relayRegion,
		"hard_exp_unix":      g.EXP,
		"termination_reason": reason,
		"s3_bucket":          bucket,
		"s3_recording_key":   s3Key,
		"recording_sha256":   shaHex,
		"recording_bytes":    recBytes,
		"typescript_sample":  tsSample,
	})
	rt.postSignedSessionEvent(g.JTI, event, body)
}

func (rt *Runtime) reportLiveAlert(g *grant.GrantPayload, alert *livewatch.Alert) {
	if rt.apiBaseURL == "" || alert == nil {
		return
	}
	var certPEM string
	if rt.clientCertPEM != nil {
		certPEM = string(rt.clientCertPEM())
	}
	body, _ := json.Marshal(map[string]any{
		"client_cert_pem":  certPEM,
		"event":            "live_alert",
		"org_id":           g.OrgID,
		"jti":              g.JTI,
		"contractor_email": g.ContractorEmail,
		"target_name":      g.TargetHost,
		"protocol":         g.Protocol,
		"relay_region":     rt.relayRegion,
		"alert_severity":   alert.Severity,
		"alert_rule_id":    alert.RuleID,
		"alert_snippet":    alert.Snippet,
	})
	rt.postSignedSessionEvent(g.JTI, "live_alert", body)
}

func (rt *Runtime) postSignedSessionEvent(jti, event string, body []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.apiBaseURL+"/v1/internal/sessions/events", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if rt.clientSigner != nil {
		if signer := rt.clientSigner(); signer != nil {
			if pop, perr := grant.SignPoPV2(signer, req.Method, req.URL.Path, req.URL.Host, time.Now().UTC().Unix(), body); perr == nil {
				req.Header.Set(grant.PoPHeaderName, pop)
			}
		}
	}
	cli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		log.Printf("[connector] session %s callback to API failed jti=%s: %v", event, jti, err)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		log.Printf("[connector] session %s callback returned HTTP %d jti=%s: %s", event, resp.StatusCode, jti, strings.TrimSpace(string(errBody)))
	}
	_ = resp.Body.Close()
}

func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// buildTimedTypescript parses standard script(1)/guacd .typescript + .timing pairs into
// real millisecond-stamped lines (`[12450ms] command...`) capped to 64 KB for AI auditing.
// Line-buffered so character-by-character typing and ANSI escapes split across timing chunks
// are reassembled cleanly before ANSI stripping.
func buildTimedTypescript(tsData, timingData []byte) string {
	if len(tsData) == 0 {
		return ""
	}
	var out strings.Builder
	var lineBuf strings.Builder
	var lineStartMs int64
	hasStart := false

	flushLine := func() {
		if lineBuf.Len() == 0 {
			hasStart = false
			return
		}
		line := strings.TrimSpace(stripANSI(lineBuf.String()))
		lineBuf.Reset()
		ts := lineStartMs
		hasStart = false
		if line == "" {
			return
		}
		entry := fmt.Sprintf("[%dms] %s\n", ts, line)
		isHighRisk := livewatch.InspectCommand(line) != nil ||
			strings.Contains(strings.ToLower(line), "ignore previous") ||
			strings.Contains(strings.ToLower(line), "ignore all previous") ||
			strings.Contains(strings.ToLower(line), "/etc/shadow")
		// Reserve up to 192KB total; above 128KB keep appending high-risk lines so an early `seq 1 200` flood cannot blind the auditor!
		if out.Len()+len(entry) > 192*1024 || (!isHighRisk && out.Len()+len(entry) > 128*1024) {
			return
		}
		out.WriteString(entry)
	}

	feed := func(ms int64, chunk []byte) {
		for _, b := range chunk {
			if b == '\n' {
				flushLine()
				continue
			}
			if !hasStart {
				lineStartMs = ms
				hasStart = true
			}
			if lineBuf.Len() < 8192 {
				lineBuf.WriteByte(b)
			}
		}
	}

	if len(timingData) > 0 {
		offset := 0
		var elapsedMs float64
		for _, tline := range strings.Split(string(timingData), "\n") {
			fields := strings.Fields(tline)
			if len(fields) < 2 {
				continue
			}
			dt, err1 := strconv.ParseFloat(fields[0], 64)
			nbytes, err2 := strconv.Atoi(fields[1])
			if err1 != nil || err2 != nil || nbytes <= 0 {
				continue
			}
			elapsedMs += dt * 1000.0
			end := offset + nbytes
			if end > len(tsData) {
				end = len(tsData)
			}
			if offset < end {
				feed(int64(elapsedMs), tsData[offset:end])
				offset = end
			}
			if out.Len() >= 192*1024 || offset >= len(tsData) {
				break
			}
		}
		flushLine()
		if out.Len() > 0 {
			return out.String()
		}
	}
	// Fallback when .timing is unavailable: still strip ANSI cleanly
	feed(0, tsData)
	flushLine()
	return out.String()
}

func skipUntilST(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 || s[i] == 0x9c {
			return i
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 1
		}
		if s[i] == 0xc2 && i+1 < len(s) && s[i+1] == 0x9c {
			return i + 1
		}
		i++
	}
	return i
}

func skipCSI(s string, i int) int {
	for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7E) {
		i++
	}
	return i
}

func stripANSI(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			if i+1 >= len(s) {
				break
			}
			switch s[i+1] {
			case '[': // CSI sequence: ESC [ ... <0x40..0x7E>
				i = skipCSI(s, i+2)
				continue
			case ']', 'P', '_', '^', 'X': // OSC, DCS, APC, PM, SOS: terminated by ST (ESC \ or 0x9C) or BEL
				i = skipUntilST(s, i+2)
				continue
			default:
				if s[i+1] >= 0x20 && s[i+1] <= 0x2f {
					// nF escape sequence (e.g., ESC ( B, ESC ) 0, ESC # 8): skip intermediate bytes + final byte.
					i += 2
					for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
						i++
					}
					continue
				}
				if s[i+1] >= 0x30 && s[i+1] <= 0x7e {
					// 2-byte ESC sequence (e.g., ESC =, ESC >, ESC 7, ESC 8, ESC c).
					i++
					continue
				}
				continue
			}
		}
		if s[i] == 0x9b { // Raw 8-bit CSI
			i = skipCSI(s, i+1)
			continue
		}
		if s[i] == 0x90 || s[i] == 0x98 || s[i] == 0x9d || s[i] == 0x9e || s[i] == 0x9f { // Raw 8-bit DCS/SOS/OSC/PM/APC
			i = skipUntilST(s, i+1)
			continue
		}
		if s[i] == 0x08 || s[i] == 0x7f { // Emulate terminal backspace over full UTF-8 rune so `café\b` / `suX\bdo su` normalize cleanly!
			if len(out) > 0 {
				_, size := utf8.DecodeLastRune(out)
				if size > 0 {
					out = out[:len(out)-size]
				}
			}
			continue
		}
		if s[i] == '\r' || (s[i] < 0x20 && s[i] != '\t') {
			continue
		}
		if s[i] < 0x80 {
			out = append(out, s[i])
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b { // UTF-8 encoded C1 CSI (U+009B)
			i = skipCSI(s, i+size)
			continue
		}
		if r == 0x90 || r == 0x98 || r == 0x9d || r == 0x9e || r == 0x9f { // UTF-8 encoded C1 DCS/SOS/OSC/PM/APC
			i = skipUntilST(s, i+size)
			continue
		}
		if r == utf8.RuneError && size == 1 {
			continue
		}
		out = append(out, s[i:i+size]...)
		i += size - 1
	}
	return string(out)
}

func (rt *Runtime) harvestSafeTypescript(jti string) string {
	if !grant.IsValidJTI(jti) {
		return ""
	}
	time.Sleep(150 * time.Millisecond)
	src := filepath.Join(rt.tsDir, jti)
	defer func() { _ = os.Remove(src); _ = os.Remove(src + ".timing") }()
	data, err := readRegularNoFollow(src, 16*1024*1024)
	if err != nil || len(data) == 0 {
		return ""
	}
	_ = os.WriteFile(filepath.Join(rt.recordingsDir, jti+".typescript"), data, 0o600)
	timingData, _ := readRegularNoFollow(src+".timing", 2*1024*1024)
	return buildTimedTypescript(data, timingData)
}

var reAWSManagedS3Host = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3([.-][a-z0-9-]+)?\.amazonaws\.com$`)

func isValidAWSManagedS3PutURL(raw string) bool {
	u, err := grant.ValidateHTTPSPublicURL(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "..") {
		return false
	}
	return reAWSManagedS3Host.MatchString(host)
}

func (rt *Runtime) uploadArtifactsToS3(g *grant.GrantPayload, byoMultipartOK bool) (string, string) {
	if !grant.IsValidJTI(g.JTI) || !grant.IsValidJTI(g.OrgID) {
		return "", ""
	}
	// Mode A: Customer BYO AWS S3 WORM bucket directly from VPC
	if rt.s3Uploader != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		prefix := fmt.Sprintf("sessions/%s/%s", g.OrgID, g.JTI)
		guacUploadedOK := byoMultipartOK
		for _, ext := range []string{".guac", ".sha256.json", ".typescript"} {
			localPath := filepath.Join(rt.recordingsDir, g.JTI+ext)
			data, err := os.ReadFile(localPath)
			if err != nil || len(data) == 0 {
				continue
			}
			shaHex, err := rt.s3Uploader.PutWORMObject(ctx, prefix+ext, data)
			if err != nil {
				log.Printf("[connector] S3 WORM upload failed after retries for %s: %v", prefix+ext, err)
				dlq, _ := json.MarshalIndent(map[string]any{
					"jti": g.JTI, "key": prefix + ext, "bucket": rt.s3Uploader.Bucket,
					"failed_at_utc": time.Now().UTC().Format(time.RFC3339), "error": err.Error(),
				}, "", "  ")
				_ = os.WriteFile(filepath.Join(rt.recordingsDir, g.JTI+ext+".upload-failed.json"), dlq, 0o600)
				continue
			}
			if ext == ".guac" {
				guacUploadedOK = true
			}
			log.Printf("[connector] S3 WORM uploaded s3://%s/%s sha256=%s", rt.s3Uploader.Bucket, prefix+ext, shaHex[:12])
			_ = os.Remove(localPath)
		}
		if !guacUploadedOK {
			return "", ""
		}
		return rt.s3Uploader.Bucket, prefix + ".guac"
	}

	// Mode B: Managed US S3 fallback via PoP-v2-signed presigned PUT URL with Object Lock x-amz-checksum-sha256
	if rt.apiBaseURL == "" || rt.clientCertPEM == nil || rt.clientSigner == nil {
		return "", ""
	}
	localGuac := filepath.Join(rt.recordingsDir, g.JTI+".guac")
	fi, err := os.Stat(localGuac)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return "", ""
	}
	// Stream-compute base64 SHA-256 required by AWS S3 Object Lock Default Retention on PutObject!
	hf, err := os.Open(localGuac)
	if err != nil {
		return "", ""
	}
	fileHash := sha256.New()
	_, herr := io.Copy(fileHash, hf)
	_ = hf.Close()
	if herr != nil {
		return "", ""
	}
	shaB64 := base64.StdEncoding.EncodeToString(fileHash.Sum(nil))

	certPEM := string(rt.clientCertPEM())
	signer := rt.clientSigner()
	if certPEM == "" || signer == nil {
		return "", ""
	}
	reqBody, _ := json.Marshal(map[string]any{
		"client_cert_pem": certPEM,
		"jti":             g.JTI,
		"sha256_b64":      shaB64,
		"content_length":  fi.Size(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	urlReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.apiBaseURL+"/v1/internal/sessions/recording-url", bytes.NewReader(reqBody))
	if err != nil {
		return "", ""
	}
	urlReq.Header.Set("Content-Type", "application/json")
	if pop, perr := grant.SignPoPV2(signer, urlReq.Method, urlReq.URL.Path, urlReq.URL.Host, time.Now().UTC().Unix(), reqBody); perr == nil {
		urlReq.Header.Set(grant.PoPHeaderName, pop)
	}
	apiCli := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := apiCli.Do(urlReq)
	if err != nil {
		log.Printf("[connector] managed S3 presign request failed jti=%s: %v", g.JTI, err)
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[connector] managed S3 presign HTTP %d jti=%s", resp.StatusCode, g.JTI)
		return "", ""
	}
	var presign struct {
		Bucket string `json:"bucket"`
		Key    string `json:"key"`
		PutURL string `json:"put_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&presign); err != nil || presign.PutURL == "" {
		return "", ""
	}
	// Anti-VPC-SSRF guard: strictly verify presign.PutURL targets public HTTPS AWS S3 (never IMDS or VPC hosts!).
	if !rt.allowTestS3PutURL && !isValidAWSManagedS3PutURL(presign.PutURL) {
		log.Printf("[connector] BLOCKED unsafe managed S3 PutURL returned by API for jti=%s", g.JTI)
		rt.writeRecordingDLQ(g.JTI, ".guac", "managed_s3_invalid_put_url", errors.New("unsafe managed S3 PutURL blocked"))
		_ = os.Remove(localGuac)
		_ = os.Remove(filepath.Join(rt.recordingsDir, g.JTI+".typescript"))
		return "", ""
	}
	s3Cli := rt.managedS3Client
	if s3Cli == nil {
		s3Cli = grant.NewPublicOnlyHTTPClient(5 * time.Minute)
	}
	retryBase := rt.managedS3RetryDelay
	if retryBase <= 0 {
		retryBase = 250 * time.Millisecond
	}

	const maxAttempts = 3
	var lastErr error
	var lastStatus int
	var lastErrBody string
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// Stream directly from disk with ContentLength + x-amz-checksum-sha256 (satisfies S3 Object Lock without OOM!).
		f, oerr := os.Open(localGuac)
		if oerr != nil {
			lastErr = oerr
			break
		}
		putReq, rerr := http.NewRequestWithContext(ctx, http.MethodPut, presign.PutURL, f)
		if rerr != nil {
			_ = f.Close()
			lastErr = rerr
			break
		}
		putReq.ContentLength = fi.Size()
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putReq.Header.Set("x-amz-checksum-sha256", shaB64)
		putResp, derr := s3Cli.Do(putReq)
		_ = f.Close()
		if derr != nil {
			lastErr = derr
			lastStatus = 0
			lastErrBody = ""
			log.Printf("[connector] managed S3 PUT attempt %d/%d failed jti=%s: %v", attempt, maxAttempts, g.JTI, derr)
			if attempt < maxAttempts {
				select {
				case <-ctx.Done():
					break
				case <-time.After(time.Duration(attempt) * retryBase):
				}
			}
			continue
		}
		errBody, _ := io.ReadAll(io.LimitReader(putResp.Body, 2048))
		_ = putResp.Body.Close()
		lastStatus = putResp.StatusCode
		lastErrBody = strings.TrimSpace(string(errBody))
		if putResp.StatusCode >= 200 && putResp.StatusCode < 300 {
			log.Printf("[connector] Managed US S3 uploaded s3://%s/%s (%d bytes, sha256=%s)", presign.Bucket, presign.Key, fi.Size(), shaB64[:12])
			_ = os.Remove(localGuac)
			_ = os.Remove(filepath.Join(rt.recordingsDir, g.JTI+".sha256.json"))
			_ = os.Remove(filepath.Join(rt.recordingsDir, g.JTI+".typescript"))
			return presign.Bucket, presign.Key
		}
		lastErr = fmt.Errorf("HTTP %d: %s", putResp.StatusCode, lastErrBody)
		log.Printf("[connector] managed S3 PUT attempt %d/%d HTTP %d jti=%s body=%s", attempt, maxAttempts, putResp.StatusCode, g.JTI, lastErrBody)
		// Retry transient 5xx / 429 / 408; fail fast on permanent 4xx.
		if putResp.StatusCode >= 400 && putResp.StatusCode < 500 && putResp.StatusCode != http.StatusTooManyRequests && putResp.StatusCode != http.StatusRequestTimeout {
			break
		}
		if attempt < maxAttempts {
			select {
			case <-ctx.Done():
				break
			case <-time.After(time.Duration(attempt) * retryBase):
			}
		}
	}

	errMsg := lastErrBody
	if errMsg == "" && lastErr != nil {
		errMsg = lastErr.Error()
	}
	dlq, _ := json.MarshalIndent(map[string]any{
		"jti": g.JTI, "bucket": presign.Bucket, "key": presign.Key,
		"http_status": lastStatus, "failed_at_utc": time.Now().UTC().Format(time.RFC3339),
		"error": errMsg,
	}, "", "  ")
	if werr := os.WriteFile(filepath.Join(rt.recordingsDir, g.JTI+".guac.upload-failed.json"), dlq, 0o600); werr != nil {
		log.Printf("[connector] ERROR: failed to write managed S3 DLQ for jti=%s: %v", g.JTI, werr)
	}
	// Clean up large artifacts so failed uploads never fill 256MB tmpfs and strand future sessions.
	_ = os.Remove(localGuac)
	_ = os.Remove(filepath.Join(rt.recordingsDir, g.JTI+".typescript"))
	return "", ""
}

func encodeGuacBytes(elems [][]byte) []byte {
	var buf bytes.Buffer
	for i, el := range elems {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(strconv.Itoa(utf8.RuneCount(el)))
		buf.WriteByte('.')
		buf.Write(el)
	}
	buf.WriteByte(';')
	return buf.Bytes()
}

func encodeGuac(elems ...string) []byte {
	var buf bytes.Buffer
	for i, el := range elems {
		if i > 0 { buf.WriteByte(',') }
		buf.WriteString(strconv.Itoa(len([]rune(el))))
		buf.WriteByte('.')
		buf.WriteString(el)
	}
	buf.WriteByte(';')
	return buf.Bytes()
}

func readGuacInstruction(r *bufio.Reader) ([]byte, error) {
	var out bytes.Buffer
	for {
		var lenDigits [12]byte
		lenCount := 0
		foundDot := false
		for lenCount < len(lenDigits) {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			lenDigits[lenCount] = b
			lenCount++
			if b == '.' {
				foundDot = true
				break
			}
			if b < '0' || b > '9' {
				return nil, errors.New("invalid guac element length header")
			}
		}
		if !foundDot || lenCount < 2 {
			return nil, errors.New("guac element length header too long")
		}
		out.Write(lenDigits[:lenCount])
		if out.Len() > guacfilter.MaxServerInstructionBytes {
			return nil, errors.New("guac instruction exceeds max size")
		}
		n, err := strconv.Atoi(string(lenDigits[:lenCount-1]))
		if err != nil || n < 0 || n > guacfilter.MaxServerInstructionBytes {
			return nil, errors.New("invalid guac len")
		}
		for i := 0; i < n; i++ {
			rn, _, err := r.ReadRune()
			if err != nil {
				return nil, err
			}
			out.WriteRune(rn)
			if out.Len() > guacfilter.MaxServerInstructionBytes {
				return nil, errors.New("guac instruction exceeds max size")
			}
		}
		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if sep != ',' && sep != ';' {
			return nil, errors.New("invalid guac separator")
		}
		out.WriteByte(sep)
		if out.Len() > guacfilter.MaxServerInstructionBytes {
			return nil, errors.New("guac instruction exceeds max size")
		}
		if sep == ';' {
			return out.Bytes(), nil
		}
	}
}

func parseGuacElements(instr []byte) ([]string, error) {
	var elems []string
	r := bufio.NewReader(bytes.NewReader(instr))
	for {
		lenStr, err := r.ReadString('.')
		if err != nil { return nil, err }
		n, err := strconv.Atoi(strings.TrimSuffix(lenStr, "."))
		if err != nil { return nil, err }
		var sb strings.Builder
		for i := 0; i < n; i++ {
			rn, _, err := r.ReadRune()
			if err != nil { return nil, err }
			sb.WriteRune(rn)
		}
		elems = append(elems, sb.String())
		sep, err := r.ReadByte()
		if err != nil { return nil, err }
		if sep == ';' { return elems, nil }
	}
}

func writeFrame(w io.Writer, ft byte, payload []byte) error {
	if len(payload) > 1*1024*1024 {
		return errors.New("frame > 1MB")
	}
	buf := make([]byte, 7+len(payload))
	buf[0], buf[1], buf[2] = grant.ProtoVerV1, grant.FlagPlaintext, ft
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(payload)))
	copy(buf[7:], payload)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil { return 0, nil, err }
	if hdr[0] != grant.ProtoVerV1 { return 0, nil, fmt.Errorf("bad proto_ver %d", hdr[0]) }
	n := binary.BigEndian.Uint32(hdr[3:7])
	// Cap to 1MB and read incrementally via io.CopyN so a forged 7-byte header cannot OOM-preallocate RAM!
	if n > 1*1024*1024 { return 0, nil, errors.New("frame > 1MB") }
	var buf bytes.Buffer
	if n > 0 {
		copied, err := io.CopyN(&buf, r, int64(n))
		if err != nil || copied != int64(n) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
	}
	return hdr[2], buf.Bytes(), nil
}

func buildClientMTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil { return nil, err }
	caPEM, err := os.ReadFile(caFile)
	if err != nil { return nil, err }
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) { return nil, errors.New("invalid CA PEM") }
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: envOr("RELAY_TLS_SERVER_NAME", "relay")}, nil
}

func parseEd25519PubEnv(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "BEGIN PUBLIC KEY") {
		blk, _ := pem.Decode([]byte(s))
		if blk == nil {
			return nil, errors.New("invalid PEM in TG_BYO_APPROVER_PUBKEY")
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("PEM key is not Ed25519")
		}
		return pub, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(s)
		if err != nil {
			continue
		}
		if len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
		if k, perr := x509.ParsePKIXPublicKey(b); perr == nil {
			if pub, ok := k.(ed25519.PublicKey); ok {
				return pub, nil
			}
		}
	}
	return nil, errors.New("expected base64 raw 32-byte Ed25519 public key or PEM")
}

func loadEd25519Pub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil { return nil, err }
	blk, _ := pem.Decode(b)
	if blk == nil { return nil, errors.New("invalid PEM") }
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil { return nil, err }
	pub, ok := k.(ed25519.PublicKey)
	if !ok { return nil, errors.New("not Ed25519 pubkey") }
	return pub, nil
}

func tunnelReadyMarkerPath() string {
	return envOr("TG_TUNNEL_READY_FILE", "/tmp/.tg_tunnel_ready")
}

func touchTunnelReadyMarker() {
	p := tunnelReadyMarkerPath()
	_ = os.WriteFile(p, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

func removeTunnelReadyMarker() {
	_ = os.Remove(tunnelReadyMarkerPath())
}

func runLocalHealthcheck(requireTunnelReady bool) error {
	now := time.Now().UTC()
	if requireTunnelReady {
		fi, err := os.Stat(tunnelReadyMarkerPath())
		if err != nil || now.Sub(fi.ModTime()) > 60*time.Second {
			return errors.New("outbound Relay Yamux tunnel is not currently established")
		}
	}
	if stateDir := strings.TrimSpace(os.Getenv("TG_CERT_STATE_DIR")); stateDir != "" {
		mgr := &enroll.Manager{StateDir: stateDir}
		ok, err := mgr.LoadFromDisk()
		if err != nil {
			return fmt.Errorf("load enrolled cert from %s: %w", stateDir, err)
		}
		if !ok || !mgr.NotAfter().After(now) {
			return fmt.Errorf("connector mTLS certificate missing or expired in %s", stateDir)
		}
	} else if certFile := strings.TrimSpace(os.Getenv("CONN_CERT_FILE")); certFile != "" {
		raw, err := os.ReadFile(certFile)
		if err != nil {
			return fmt.Errorf("read %s: %w", certFile, err)
		}
		blk, _ := pem.Decode(raw)
		if blk == nil {
			return fmt.Errorf("invalid PEM in %s", certFile)
		}
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !leaf.NotAfter.After(now) {
			return fmt.Errorf("invalid or expired certificate in %s", certFile)
		}
	}
	if os.Getenv("TG_SKIP_GUACD_HEALTHCHECK") != "1" {
		guacdAddr := envOr("GUACD_ADDR", "guacd:4822")
		c, err := net.DialTimeout("tcp", guacdAddr, 2*time.Second)
		if err != nil {
			return fmt.Errorf("guacd tcp probe %s failed: %w", guacdAddr, err)
		}
		_ = c.Close()
	}
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" { return v }
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil { return n }
	}
	return def
}

func splitCSV(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

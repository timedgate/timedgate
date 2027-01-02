package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/timedgate/timedgate/pkg/rewind"
)

const maxRewindDownloadBytes = 32 * 1024 * 1024

type rewindPointMeta struct {
	RewindID     string   `json:"rewind_id"`
	SessionJTI   string   `json:"session_jti"`
	RequestID    string   `json:"request_id,omitempty"`
	TargetID     string   `json:"target_id"`
	TargetName   string   `json:"target_name,omitempty"`
	ActorEmail   string   `json:"actor_email"`
	Operations   []string `json:"operations,omitempty"`
	Tables       []string `json:"tables,omitempty"`
	TotalRows    int      `json:"total_rows"`
	BundleSHA256 string   `json:"bundle_sha256"`
	Status       string   `json:"status"` // "available" | "rewound" | "conflict_halted"
	CommittedAt  string   `json:"committed_at_utc"`
	RewoundAt    string   `json:"rewound_at_utc,omitempty"`
	DownloadURL  string   `json:"download_url,omitempty"`
	InlineB64    string   `json:"bundle_gzip_b64,omitempty"`
}

func cmdRewind(args []string) {
	if len(args) == 0 || hasHelpFlag(args) && len(args) == 1 {
		printRewindUsage()
		return
	}
	sub := args[0]
	switch sub {
	case "list":
		cmdRewindList(args[1:])
	case "preview":
		cmdRewindPreview(args[1:])
	case "apply":
		cmdRewindApply(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown `tg rewind` subcommand %q (expected list, preview, or apply)\n\n", sub)
		printRewindUsage()
		os.Exit(1)
	}
}

func printRewindUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  tg rewind list [--target <name-or-id>] [--session <jti>] [--json]
  tg rewind preview <rewind-id> [--bundle-file <path.json.gz>] [--sha256 <hex>] [--json]
  tg rewind apply <rewind-id> [--request <approved-request-or-target>] [--bundle-file <path.json.gz>] [--sha256 <hex>] [--skip-conflicts] [--host-key-fingerprint SHA256:...] [--json]

Surgical row-level optimistic-CAS undo for AI agent and engineer PostgreSQL mutations (<1s, zero PITR downtime).`)
}

func cmdRewindList(args []string) {
	fs := flag.NewFlagSet("rewind list", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	targetFilter := fs.String("target", "", "Filter by target name or UUID")
	sessFilter := fs.String("session", "", "Filter by session JTI")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cfg := mustLoadConfig()
	q := url.Values{}
	if strings.TrimSpace(*targetFilter) != "" {
		q.Set("target", strings.TrimSpace(*targetFilter))
	}
	if strings.TrimSpace(*sessFilter) != "" {
		q.Set("session_jti", strings.TrimSpace(*sessFilter))
	}
	path := "/v1/rewind-points"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var resp struct {
		RewindPoints []rewindPointMeta `json:"rewind_points"`
	}
	if err := apiDo(cfg, http.MethodGet, path, nil, &resp); err != nil {
		fmt.Fprintf(os.Stderr, "tg rewind list failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp.RewindPoints)
		return
	}
	if len(resp.RewindPoints) == 0 {
		fmt.Println("No committed TimedGate Rewind points found.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "REWIND_ID\tCOMMITTED_AT\tTARGET\tACTOR\tTABLES\tROWS\tSTATUS")
	for _, rp := range resp.RewindPoints {
		tgt := rp.TargetName
		if tgt == "" {
			tgt = rp.TargetID
		}
		fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			rp.RewindID,
			rp.CommittedAt,
			tgt,
			rp.ActorEmail,
			strings.Join(rp.Tables, ","),
			rp.TotalRows,
			rp.Status,
		)
	}
	_ = tw.Flush()
}

func loadVerifiedRewindBundle(cfg cliConfig, rewindID, bundleFile, expectedSHA string) (*rewind.DeltaBundle, *rewindPointMeta, error) {
	var rawBytes []byte
	var meta *rewindPointMeta

	if strings.TrimSpace(bundleFile) != "" {
		data, err := os.ReadFile(strings.TrimSpace(bundleFile))
		if err != nil {
			return nil, nil, fmt.Errorf("read local rewind bundle %s: %w", bundleFile, err)
		}
		rawBytes = data
	} else {
		if strings.TrimSpace(rewindID) == "" {
			return nil, nil, errors.New("rewind_id is required when --bundle-file is not provided")
		}
		var detail rewindPointMeta
		if err := apiDo(cfg, http.MethodGet, "/v1/rewind-points/"+url.PathEscape(strings.TrimSpace(rewindID)), nil, &detail); err != nil {
			return nil, nil, fmt.Errorf("fetch rewind point %s: %w", rewindID, err)
		}
		meta = &detail
		if expectedSHA == "" && detail.BundleSHA256 != "" {
			expectedSHA = detail.BundleSHA256
		}
		if detail.InlineB64 != "" {
			b, err := decodeBase64Flexible(detail.InlineB64)
			if err != nil {
				return nil, nil, fmt.Errorf("decode inline rewind bundle: %w", err)
			}
			rawBytes = b
		} else if detail.DownloadURL != "" {
			if err := validateEndpointURL(stripQueryForSchemeCheck(detail.DownloadURL), "https", "http"); err != nil {
				return nil, nil, fmt.Errorf("untrusted rewind bundle download URL: %w", err)
			}
			client := &http.Client{Timeout: 30 * time.Second}
			resp, err := client.Get(detail.DownloadURL)
			if err != nil {
				return nil, nil, fmt.Errorf("download rewind bundle from S3: %w", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, nil, fmt.Errorf("download rewind bundle returned HTTP %d", resp.StatusCode)
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxRewindDownloadBytes))
			if err != nil {
				return nil, nil, fmt.Errorf("read rewind bundle stream: %w", err)
			}
			rawBytes = data
		} else {
			return nil, nil, fmt.Errorf("rewind point %s returned neither inline bundle nor download URL", rewindID)
		}
	}

	if wantHex := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(expectedSHA, "sha256:"))); wantHex != "" {
		sum := sha256.Sum256(rawBytes)
		gotHex := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
			return nil, nil, fmt.Errorf("rewind bundle SHA-256 integrity verification failed: got %s, expected %s", gotHex, wantHex)
		}
	}

	bundle, err := rewind.ParseDeltaBundle(rawBytes)
	if err != nil {
		return nil, nil, err
	}
	return bundle, meta, nil
}

func stripQueryForSchemeCheck(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func decodeBase64Flexible(s string) ([]byte, error) {
	var raw struct {
		B []byte `json:"b"`
	}
	if err := json.Unmarshal([]byte(`{"b":"`+strings.TrimSpace(s)+`"}`), &raw); err == nil {
		return raw.B, nil
	}
	return nil, errors.New("invalid base64 payload")
}

func cmdRewindPreview(args []string) {
	fs := flag.NewFlagSet("rewind preview", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	bundleFile := fs.String("bundle-file", "", "Optional offline gzipped/JSON rewind delta bundle path")
	shaFlag := fs.String("sha256", "", "Optional expected SHA-256 hex digest of bundle")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(reorderPositionalArgs(args, map[string]bool{"--bundle-file": true, "--sha256": true}))

	rewindID := ""
	if fs.NArg() > 0 {
		rewindID = fs.Arg(0)
	}
	var cfg cliConfig
	if strings.TrimSpace(*bundleFile) == "" {
		cfg = mustLoadConfig()
	}
	bundle, _, err := loadVerifiedRewindBundle(cfg, rewindID, *bundleFile, *shaFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg rewind preview failed: %v\n", err)
		os.Exit(1)
	}
	res, err := rewind.ApplyRewind(nil, bundle, rewind.ApplyOptions{DryRun: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg rewind preview plan failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	fmt.Printf("TimedGate Rewind Dry-Run Plan for %s (%d steps, %d row operations):\n\n", bundle.RewindID, res.AppliedSteps, res.AppliedRows)
	for i, sql := range res.PlannedSQL {
		fmt.Printf("  [%d] %s\n", i+1, sql)
	}
}

func cmdRewindApply(args []string) {
	fs := flag.NewFlagSet("rewind apply", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	reqTarget := fs.String("request", "", "Approved PostgreSQL request UUID or target name (auto-resolved from rewind metadata when omitted)")
	bundleFile := fs.String("bundle-file", "", "Optional local gzipped/JSON rewind delta bundle path")
	shaFlag := fs.String("sha256", "", "Optional expected SHA-256 hex digest of bundle")
	skipConflicts := fs.Bool("skip-conflicts", false, "Apply non-conflicting rows even if concurrent writes modified other rows")
	hostKeyFP := fs.String("host-key-fingerprint", "", "Optional pinned Connector Ed25519 host key fingerprint (SHA256:...)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(reorderPositionalArgs(args, map[string]bool{
		"--request": true, "--bundle-file": true, "--sha256": true, "--host-key-fingerprint": true,
	}))

	rewindID := ""
	if fs.NArg() > 0 {
		rewindID = fs.Arg(0)
	}
	cfg := mustLoadConfig()
	bundle, meta, err := loadVerifiedRewindBundle(cfg, rewindID, *bundleFile, *shaFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg rewind apply preflight failed: %v\n", err)
		os.Exit(1)
	}

	lookupTarget := strings.TrimSpace(*reqTarget)
	if lookupTarget == "" && meta != nil {
		if meta.RequestID != "" {
			lookupTarget = meta.RequestID
		} else if meta.TargetName != "" {
			lookupTarget = meta.TargetName
		} else {
			lookupTarget = meta.TargetID
		}
	}
	if lookupTarget == "" {
		lookupTarget = bundle.TargetID
	}
	resolved, err := resolveActiveApprovedRequest(cfg, lookupTarget, "postgres")
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve approved PostgreSQL grant for rewind: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := executeE2EERewind(ctx, cfg, resolved, *hostKeyFP, bundle, rewind.ApplyOptions{
		DryRun:             false,
		ForceSkipConflicts: *skipConflicts,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg rewind apply failed: %v\n", err)
		os.Exit(1)
	}

	if !res.RolledBackOnConflict && bundle.RewindID != "" && strings.TrimSpace(*bundleFile) == "" {
		_ = apiDo(cfg, http.MethodPost, "/v1/rewind-points/"+url.PathEscape(bundle.RewindID)+"/mark-applied", map[string]any{
			"applied_rows":          res.AppliedRows,
			"skipped_conflict_rows": res.SkippedConflictRows,
		}, nil)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.RolledBackOnConflict {
			os.Exit(2)
		}
		return
	}

	if res.RolledBackOnConflict {
		fmt.Fprintf(os.Stderr, "REWIND HALTED (Optimistic-CAS Conflict Detected — 0 rows modified, transaction rolled back safely):\n")
		for i, c := range res.Conflicts {
			fmt.Fprintf(os.Stderr, "  [%d] %s (%s) PK=%v conflicting_columns=%v\n      reason: %s\n", i+1, c.Table, c.Op, c.PK, c.ConflictingColumns, c.Reason)
		}
		os.Exit(2)
	}
	fmt.Printf("TimedGate Rewind %s applied cleanly over E2EE tunnel: %d rows restored across %d steps.\n", bundle.RewindID, res.AppliedRows, res.AppliedSteps)
}

type pgxSimpleQueryRunner struct {
	ctx  context.Context
	conn *pgx.Conn
}

func (r *pgxSimpleQueryRunner) ExecRows(sqlText string) ([][]string, error) {
	rows, err := r.conn.Query(r.ctx, sqlText)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]string
	for rows.Next() {
		vals, verr := rows.Values()
		if verr != nil {
			return nil, verr
		}
		strRow := make([]string, len(vals))
		for i, v := range vals {
			if v == nil {
				strRow[i] = ""
			} else if s, ok := v.(string); ok {
				strRow[i] = s
			} else {
				b, _ := json.Marshal(v)
				strRow[i] = string(b)
			}
		}
		out = append(out, strRow)
	}
	return out, rows.Err()
}

func executeE2EERewind(
	ctx context.Context,
	cfg cliConfig,
	resolved requestSummary,
	hostKeyFP string,
	bundle *rewind.DeltaBundle,
	applyOpts rewind.ApplyOptions,
) (*rewind.ApplyResult, error) {
	if applyOpts.DryRun {
		return rewind.ApplyRewind(nil, bundle, applyOpts)
	}
	encStream, _, err := openE2EEDBStream(cfg, resolved.ID, resolved.TargetID, hostKeyFP, os.Stderr)
	if err != nil {
		return nil, err
	}
	defer encStream.Close()

	pgCfg, err := pgx.ParseConfig("postgres://timedgate@127.0.0.1:5432/timedgate?sslmode=disable")
	if err != nil {
		return nil, err
	}
	pgCfg.ConnectTimeout = 15 * time.Second
	pgCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pgCfg.RuntimeParams["application_name"] = "TimedGate-Rewind"
	var dialOnce sync.Once
	dialed := false
	pgCfg.DialFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
		var c net.Conn
		dialOnce.Do(func() {
			dialed = true
			c = &rwcNetConn{rwc: encStream}
		})
		if c == nil {
			return nil, errors.New("single-session E2EE rewind stream already consumed")
		}
		return c, nil
	}

	conn, err := pgx.ConnectConfig(ctx, pgCfg)
	if err != nil {
		if !dialed {
			_ = encStream.Close()
		}
		return nil, err
	}
	defer conn.Close(ctx)

	runner := &pgxSimpleQueryRunner{ctx: ctx, conn: conn}
	return rewind.ApplyRewind(runner, bundle, applyOpts)
}

func reorderPositionalArgs(args []string, valueFlags map[string]bool) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

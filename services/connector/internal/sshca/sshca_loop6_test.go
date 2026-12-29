package sshca

import (
	"strings"
	"testing"
)

func TestLoop6_AllLexHardeningAndDualViewInSSHCA(t *testing.T) {
	deepParam := strings.Repeat("${a:-", 40) + `"'` + `"` + strings.Repeat("}", 40)
	deepDoubleParam := `"` + strings.Repeat("${a:-", 40) + `'` + strings.Repeat("}", 40) + `"`

	// Verify View A lexers directly before testing full isForbiddenTransferExec.
	if got := unwrapExecANSICAndLocaleQuotes(deepParam + ` && $'\x73\x63\x70' -f /etc/passwd`); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed at >32 depth: %q", got)
	}
	if got := stripExecPOSIXLineContinuations(deepParam + " && s\\\ncp -f /etc/passwd"); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A stripExecPOSIXLineContinuations failed at >32 depth: %q", got)
	}
	if got := unwrapExecANSICAndLocaleQuotes("echo \"`echo '\"'`\" && $'\\x73\\x63\\x70' -f /etc/passwd"); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on double-quoted backtick (single-quoted): %q", got)
	}
	if got := unwrapExecANSICAndLocaleQuotes("echo \"`echo \\\"'\\\"`\" && $'\\x73\\x63\\x70' -f /etc/passwd"); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on double-quoted backtick (escaped double-quoted): %q", got)
	}
	if got := unwrapExecANSICAndLocaleQuotes(`echo <(echo hi)# && $'\x73\x63\x70' -f /etc/passwd`); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on <(echo hi)#: %q", got)
	}
	if got := stripExecPOSIXLineContinuations("echo <\\\n(echo hi)# && s\\\ncp -f /etc/passwd"); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A stripExecPOSIXLineContinuations failed on split <\\\n(echo hi)#: %q", got)
	}
	if got := unwrapExecANSICAndLocaleQuotes(`echo "${x:-'}" && $'\x73\x63\x70' -f /etc/passwd`); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on double-quoted param subst literal ': %q", got)
	}
	if got := unwrapExecANSICAndLocaleQuotes(`echo "$(case a in a) echo "'";; esac)" && $'\x73\x63\x70' -f /etc/passwd`); !strings.Contains(got, "scp -f") {
		t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on case inside $(...): %q", got)
	}
	if got := stripExecPOSIXLineContinuations(`/usr/lib/openssh/sftp-server\`); got != "/usr/lib/openssh/sftp-server" {
		t.Fatalf("View A stripExecPOSIXLineContinuations failed to strip trailing EOF backslash: %q", got)
	}

	// Verify View B NUL safety rule.
	if got := aggressiveExecShellDecode(`echo "$'\x00" && sftp-server # '`); !strings.Contains(got, "sftp-server") {
		t.Fatalf("aggressiveExecShellDecode swallowed command after NUL: %q", got)
	}
	if got := aggressiveExecShellDecode(`echo "$'\0" ; $'\x73\x63\x70' -f /etc/passwd # '`); !strings.Contains(got, "scp -f") {
		t.Fatalf("aggressiveExecShellDecode failed on NUL + separator + ANSI-C: %q", got)
	}

	forbidden := []string{
		// P0-1: >32 nested contexts
		deepParam + ` && $'\x73\x63\x70' -f /etc/passwd`,
		deepParam + " && s\\\ncp -f /etc/passwd",
		deepDoubleParam + ` && $'\x73\x63\x70' -f /etc/passwd`,
		deepDoubleParam + " && s\\\ncp -f /etc/passwd",

		// P0-2: Backtick command substitution inside double/locale quotes
		"echo \"`echo '\"'`\" && $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo \"`echo \\\"'\\\"`\" && $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo \"`echo '\"'`\" && s\\\ncp -f /etc/passwd",
		"echo \"`echo \\\"'\\\"`\" && s\\\ncp -f /etc/passwd",
		"echo $\"`echo '\"'`\" && $'\\x73\\x66\\x74\\x70\\x2d\\x73\\x65\\x72\\x76\\x65\\x72'",

		// P0-3: Process substitution <(...) / >(...) followed by #
		`echo <(echo hi)# && $'\x73\x63\x70' -f /etc/passwd`,
		`echo >(cat >/dev/null)# && $'\x73\x63\x70' -f /etc/passwd`,
		"echo <(echo hi)# && s\\\ncp -f /etc/passwd",
		"echo >(cat >/dev/null)# && s\\\ncp -f /etc/passwd",
		"echo <\\\n(echo hi)# && s\\\ncp -f /etc/passwd",

		// P0-4: Double-quoted parameter expansion with literal single quote
		`echo "${x:-'}" && $'\x73\x63\x70' -f /etc/passwd`,
		"echo \"${x:-'}\" && s\\\ncp -f /etc/passwd",
		`echo "${x:-"'"}" && $'\x73\x63\x70' -f /etc/passwd`,

		// P1-1: case ... in pat) inside $(...)
		`echo "$(case a in a) echo "'";; esac)" && $'\x73\x63\x70' -f /etc/passwd`,
		"echo \"$(case a in a) echo \"'\";; esac)\" && s\\\ncp -f /etc/passwd",
		`echo "$(case a in (a) echo "'";; esac)" && $'\x73\x63\x70' -f /etc/passwd`,
		`echo "$(echo case)" && $'\x73\x63\x70' -f /etc/passwd`,

		// P0-6: Trailing EOF backslash
		`/usr/lib/openssh/sftp-server\`,
		`sftp-server\`,
		`rsync --server\`,
		`scp -f /etc/passwd\`,

		// View B NUL-safety & quote-parity-agnostic defense
		`echo "$'\x00" && sftp-server # '`,
		`echo "$'\0" ; $'\x73\x63\x70' -f /etc/passwd # '`,
		"echo 'unclosed\n' && $'\\x73\\x63\\x70' -f /etc/passwd",
	}

	for _, cmd := range forbidden {
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
		}
	}

	benign := []string{
		"curl -fsSL https://example.com/app.tar.gz | sha256sum",
		"rm -rf /tmp/build",
		"rm -f /etc/nginx/conf.d/old.conf",
		"cat mysqldump_check.sh",
		"grep TRUNCATE app.log",
		"ls -la ~/.ssh/authorized_keys",
		"echo \"`echo '\"'`\" && ls -la /tmp",
		`echo <(echo hi)# && uname -a`,
		`echo "${x:-'}" && hostname`,
		`echo "$(case a in a) echo "'";; esac)" && id`,
		"rsync -av /tmp/src /tmp/dst",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

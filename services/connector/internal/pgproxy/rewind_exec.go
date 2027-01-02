package pgproxy

import (
	"bytes"
	"net"

	"github.com/timedgate/timedgate/pkg/rewind"
)

type upConnQueryRunner struct {
	conn net.Conn
}

func (r upConnQueryRunner) ExecRows(sqlText string) ([][]string, error) {
	rows, _, _, err := execInternalSimpleQuery(r.conn, sqlText)
	return rows, err
}

// ApplyRewindOverConn executes a reverse-order optimistic-CAS rewind directly over an authenticated
// upstream PostgreSQL v3 wire connection inside the VPC Connector.
func ApplyRewindOverConn(upConn net.Conn, gzipOrJSONBundle []byte, opts rewind.ApplyOptions) (*rewind.ApplyResult, error) {
	bundle, err := rewind.ParseDeltaBundle(gzipOrJSONBundle)
	if err != nil {
		return nil, err
	}
	return rewind.ApplyRewind(upConnQueryRunner{conn: upConn}, bundle, opts)
}

func encodePGNoticePayload(message string) []byte {
	var b bytes.Buffer
	b.WriteByte('S')
	b.WriteString("NOTICE")
	b.WriteByte(0)
	b.WriteByte('C')
	b.WriteString("00000")
	b.WriteByte(0)
	b.WriteByte('M')
	b.WriteString(message)
	b.WriteByte(0)
	b.WriteByte(0)
	return b.Bytes()
}

package temosql

import _ "embed"

// Schema contains the shared SQLite/D1 DDL used by both Cloudflare D1 and the
// self-hosted Go server.
//
//go:embed schema.sql
var Schema string

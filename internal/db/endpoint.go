package db

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/redis/go-redis/v9"

	"github.com/slipalison/comporta/internal/model"
)

// Server returns the servers a connection string of type t signs in to, as
// the driver reads it: lower-case "host:port" (with the default port filled
// in), more than one joined by commas when the driver may try several
// (PostgreSQL fallback hosts, a SQL Server failover partner). Only the types
// that sign in with Entra ID are known.
//
// It decides whether a saved Entra ID secret may follow an edited
// connection string: an access token is a bearer credential for every server
// of its audience, so it must not be sent to a host it was not saved for.
func Server(t model.DBType, dsn string) (string, error) {
	var hosts []string
	switch t {
	case model.Postgres:
		cfg, err := pgconn.ParseConfig(dsn)
		if err != nil {
			return "", err
		}
		hosts = append(hosts, hostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
		for _, f := range cfg.Fallbacks {
			hosts = append(hosts, hostPort(f.Host, strconv.Itoa(int(f.Port))))
		}
	case model.MySQL:
		cfg, err := mysqlConfig(dsn)
		if err != nil {
			return "", err
		}
		hosts = append(hosts, cfg.Net+":"+strings.ToLower(cfg.Addr))
	case model.SQLServer:
		p, err := msdsn.Parse(dsn)
		if err != nil {
			return "", err
		}
		host := p.Host
		if p.Instance != "" {
			host += `\` + p.Instance
		}
		port := p.Port
		if port == 0 && p.Instance == "" {
			port = 1433 // with an instance and no port, the SQL Browser picks it
		}
		hosts = append(hosts, hostPort(host, strconv.FormatUint(port, 10)))
		if p.FailOverPartner != "" {
			hosts = append(hosts, hostPort(p.FailOverPartner, strconv.FormatUint(p.FailOverPort, 10)))
		}
	case model.Redis:
		opts, err := redis.ParseURL(dsn)
		if err != nil {
			return "", err
		}
		hosts = append(hosts, opts.Network+":"+strings.ToLower(opts.Addr))
	default:
		return "", errors.New("no server to compare for " + string(t))
	}
	slices.Sort(hosts)
	return strings.Join(slices.Compact(hosts), ","), nil
}

func hostPort(host, port string) string {
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(host), "."), port)
}

// SameServer reports whether two connections reach the same servers: same
// type, and the same hosts and ports once each connection string is parsed
// by its driver. A string that does not parse is never the same.
func SameServer(t1 model.DBType, dsn1 string, t2 model.DBType, dsn2 string) bool {
	if t1 != t2 {
		return false
	}
	if dsn1 == dsn2 {
		return true
	}
	a, err := Server(t1, dsn1)
	if err != nil {
		return false
	}
	b, err := Server(t2, dsn2)
	return err == nil && a == b
}

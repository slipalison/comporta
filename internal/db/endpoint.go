package db

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/slipalison/comporta/internal/model"
)

// EntraServer returns the servers an Entra ID connection string of type t
// signs in to: lower-case "host:port" (with the default port filled in),
// more than one joined by commas when the driver may try several
// (PostgreSQL fallback hosts, a SQL Server failover partner).
//
// They are read from the config the Entra ID sign-in connects with (see
// postgresEntraParse and its siblings), never from a parse of their own:
// this decides whether a saved secret may follow an edited connection
// string, and an access token is a bearer credential for every server of
// its audience, so it must not be sent to a host it was not saved for.
func EntraServer(t model.DBType, dsn string) (string, error) {
	var hosts []string
	var err error
	switch t {
	case model.Postgres:
		hosts, err = postgresServers(dsn)
	case model.MySQL:
		hosts, err = mysqlServers(dsn)
	case model.SQLServer:
		hosts, err = sqlserverServers(dsn)
	case model.Redis:
		hosts, err = redisServers(dsn)
	default:
		return "", errors.New("no Entra ID server for " + string(t))
	}
	if err != nil {
		return "", err
	}
	slices.Sort(hosts)
	return strings.Join(slices.Compact(hosts), ","), nil
}

func postgresServers(dsn string) ([]string, error) {
	cfg, err := postgresEntraParse(dsn)
	if err != nil {
		return nil, err
	}
	hosts := []string{hostPort(cfg.Host, strconv.Itoa(int(cfg.Port)))}
	for _, f := range cfg.Fallbacks {
		hosts = append(hosts, hostPort(f.Host, strconv.Itoa(int(f.Port))))
	}
	return hosts, nil
}

func mysqlServers(dsn string) ([]string, error) {
	cfg, err := mysqlConfig(dsn) // what mysqlEntraConfig connects with
	if err != nil {
		return nil, err
	}
	return []string{cfg.Net + ":" + strings.ToLower(cfg.Addr)}, nil
}

func sqlserverServers(dsn string) ([]string, error) {
	p, err := sqlserverEntraParse(dsn)
	if err != nil {
		return nil, err
	}
	host := p.Host
	if p.Instance != "" {
		host += `\` + p.Instance
	}
	port := p.Port
	if port == 0 && p.Instance == "" {
		port = 1433 // with an instance and no port, the SQL Browser picks it
	}
	hosts := []string{hostPort(host, strconv.FormatUint(port, 10))}
	if p.FailOverPartner != "" {
		hosts = append(hosts, hostPort(p.FailOverPartner, strconv.FormatUint(p.FailOverPort, 10)))
	}
	return hosts, nil
}

func redisServers(dsn string) ([]string, error) {
	opts, err := redisEntraParse(dsn)
	if err != nil {
		return nil, err
	}
	return []string{opts.Network + ":" + strings.ToLower(opts.Addr)}, nil
}

func hostPort(host, port string) string {
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(host), "."), port)
}

// SameEntraServer reports whether two Entra ID connections reach the same
// servers: same type, and the same hosts and ports in the configs they
// connect with. A string that does not parse is never the same.
func SameEntraServer(t1 model.DBType, dsn1 string, t2 model.DBType, dsn2 string) bool {
	if t1 != t2 {
		return false
	}
	if dsn1 == dsn2 {
		return true
	}
	a, err := EntraServer(t1, dsn1)
	if err != nil {
		return false
	}
	b, err := EntraServer(t2, dsn2)
	return err == nil && a == b
}

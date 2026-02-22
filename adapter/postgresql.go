package adapter

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/casbin/casbin/v2/model"
	_ "github.com/lib/pq" // PostgreSQL driver
)

const (
	deleteWhereTemplate = "DELETE FROM %s WHERE ptype = $1"
	andConditionTemplate = " AND v%d = $%d"
)

// PostgresAdapter represents the PostgreSQL adapter for Casbin
type PostgresAdapter struct {
	db        *sql.DB
	tableName string
}

// PostgresConfig holds configuration for PostgreSQL adapter
type PostgresConfig struct {
	Host      string
	Port      int
	User      string
	Password  string
	DBName    string
	SSLMode   string
	TableName string // Optional, defaults to "casbin_rule"

	Connection *sql.DB
}

// NewPostgresAdapter creates a new PostgreSQL adapter
func NewPostgresAdapter(c PostgresConfig) (*PostgresAdapter, error) {
	if c.TableName == "" {
		c.TableName = "casbin_rule"
	}

	if c.SSLMode == "" {
		c.SSLMode = "disable"
	}

	var err error
	if c.Connection == nil {
		dsn := fmt.Sprintf(
			"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
			c.Host, c.Port, c.User, c.Password, c.DBName, c.SSLMode,
		)

		c.Connection, err = sql.Open("postgres", dsn)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to database: %w", err)
		}

	}

	if err := c.Connection.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	adapter := &PostgresAdapter{
		db:        c.Connection,
		tableName: c.TableName,
	}

	// Create table if not exists
	if err = adapter.createTable(); err != nil {
		return nil, err
	}

	return adapter, nil
}

// createTable creates the casbin_rule table if it doesn't exist
func (a *PostgresAdapter) createTable() error {
	query := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id SERIAL PRIMARY KEY,
			ptype VARCHAR(100) NOT NULL,
			v0 VARCHAR(100),
			v1 VARCHAR(100),
			v2 VARCHAR(100),
			v3 VARCHAR(100),
			v4 VARCHAR(100),
			v5 VARCHAR(100)
		);
		CREATE INDEX IF NOT EXISTS idx_%s_ptype ON %s(ptype);
		CREATE INDEX IF NOT EXISTS idx_%s_v0 ON %s(v0);
		CREATE INDEX IF NOT EXISTS idx_%s_v1 ON %s(v1);
	`, a.tableName, a.tableName, a.tableName, a.tableName, a.tableName, a.tableName, a.tableName)

	_, err := a.db.Exec(query)
	return err
}

// LoadPolicy loads all policy rules from the database
func (a *PostgresAdapter) LoadPolicy(m model.Model) error {
	query := fmt.Sprintf("SELECT ptype, v0, v1, v2, v3, v4, v5 FROM %s", a.tableName)
	rows, err := a.db.Query(query)
	if err != nil {
		return err
	}
	defer func() {
		_ = rows.Close()
	}()

	for rows.Next() {
		var ptype, v0, v1, v2, v3, v4, v5 sql.NullString
		if err := rows.Scan(&ptype, &v0, &v1, &v2, &v3, &v4, &v5); err != nil {
			return err
		}

		rule := buildRuleFromValues(v0, v1, v2, v3, v4, v5)
		a.loadPolicyLine(ptype.String, rule, m)
	}

	return rows.Err()
}

// SavePolicy saves all policy rules to the database
func (a *PostgresAdapter) SavePolicy(m model.Model) error {
	// Start transaction
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Clear existing policies
	if _, err := tx.Exec(fmt.Sprintf("DELETE FROM %s", a.tableName)); err != nil {
		return err
	}

	// Insert all policies
	if err := a.savePoliciesForSections(tx, m); err != nil {
		return err
	}

	return tx.Commit()
}

// savePoliciesForSections saves policies for both "p" and "g" sections
func (a *PostgresAdapter) savePoliciesForSections(tx *sql.Tx, m model.Model) error {
	for sec := range m {
		if sec == "p" || sec == "g" {
			if err := a.saveSectionPolicies(tx, m[sec]); err != nil {
				return err
			}
		}
	}
	return nil
}

// saveSectionPolicies saves all policy rules for a specific section
func (a *PostgresAdapter) saveSectionPolicies(tx *sql.Tx, section map[string]*model.Assertion) error {
	for ptype, ast := range section {
		for _, rule := range ast.Policy {
			if err := a.savePolicyLine(tx, ptype, rule); err != nil {
				return err
			}
		}
	}
	return nil
}

// AddPolicy adds a policy rule to the database
func (a *PostgresAdapter) AddPolicy(sec string, ptype string, rule []string) error {
	return a.savePolicyLine(a.db, ptype, rule)
}

// RemovePolicy removes a policy rule from the database
func (a *PostgresAdapter) RemovePolicy(sec string, ptype string, rule []string) error {
	query, args := a.buildDeleteQuery(ptype, rule, 0)
	_, err := a.db.Exec(query, args...)
	return err
}

// RemoveFilteredPolicy removes policy rules that match the filter from the database
func (a *PostgresAdapter) RemoveFilteredPolicy(sec string, ptype string, fieldIndex int, fieldValues ...string) error {
	query, args := a.buildDeleteQuery(ptype, fieldValues, fieldIndex)
	_, err := a.db.Exec(query, args...)
	return err
}

// Helper functions

// buildDeleteQuery constructs a DELETE query with WHERE conditions using strings.Builder
func (a *PostgresAdapter) buildDeleteQuery(ptype string, values []string, fieldIndex int) (string, []any) {
	var queryBuilder strings.Builder
	fmt.Fprintf(&queryBuilder, deleteWhereTemplate, a.tableName)

	args := []any{ptype}
	argIndex := 2

	for i, value := range values {
		if value != "" {
			fmt.Fprintf(&queryBuilder, andConditionTemplate, fieldIndex+i, argIndex)
			args = append(args, value)
			argIndex++
		}
	}

	return queryBuilder.String(), args
}

// buildRuleFromValues constructs a rule slice from nullable string values
func buildRuleFromValues(values ...sql.NullString) []string {
	rule := make([]string, 0, len(values))
	for _, v := range values {
		if v.Valid && v.String != "" {
			rule = append(rule, v.String)
		}
	}
	return rule
}

func (a *PostgresAdapter) loadPolicyLine(ptype string, rule []string, m model.Model) {
	if ptype == "" {
		return
	}

	sec := ptype[0:1]

	switch sec {
	case "p":
		if ast, ok := m["p"][ptype]; ok {
			ast.Policy = append(ast.Policy, rule)
		}
	case "g":
		if ast, ok := m["g"][ptype]; ok {
			ast.Policy = append(ast.Policy, rule)
		}
	}
}

func (a *PostgresAdapter) savePolicyLine(executor any, ptype string, rule []string) error {
	query := fmt.Sprintf(
		"INSERT INTO %s (ptype, v0, v1, v2, v3, v4, v5) VALUES ($1, $2, $3, $4, $5, $6, $7)",
		a.tableName,
	)

	args := []any{ptype}
	for i := range 6 {
		if i < len(rule) {
			args = append(args, rule[i])
		} else {
			args = append(args, nil)
		}
	}

	var err error
	switch e := executor.(type) {
	case *sql.DB:
		_, err = e.Exec(query, args...)
	case *sql.Tx:
		_, err = e.Exec(query, args...)
	default:
		return errors.New("invalid executor type")
	}

	return err
}

// Close closes the database connection
func (a *PostgresAdapter) Close() error {
	return a.db.Close()
}

// Transaction support

// BeginTx starts a transaction
func (a *PostgresAdapter) BeginTx() (*sql.Tx, error) {
	return a.db.Begin()
}

// GetDB returns the underlying database connection
func (a *PostgresAdapter) GetDB() *sql.DB {
	return a.db
}

// ConnectionString returns the connection string (without password)
func PostgresConnectionString(c PostgresConfig) string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s dbname=%s sslmode=%s",
		c.Host, c.Port, c.User, c.DBName, c.SSLMode,
	)
}

// Batch operations for better performance

// AddPolicies adds multiple policy rules in a single transaction
func (a *PostgresAdapter) AddPolicies(sec string, ptype string, rules [][]string) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, rule := range rules {
		if err := a.savePolicyLine(tx, ptype, rule); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// RemovePolicies removes multiple policy rules in a single transaction
func (a *PostgresAdapter) RemovePolicies(sec string, ptype string, rules [][]string) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, rule := range rules {
		query, args := a.buildDeleteQuery(ptype, rule, 0)
		if _, err := tx.Exec(query, args...); err != nil {
			return err
		}
	}

	return tx.Commit()
}

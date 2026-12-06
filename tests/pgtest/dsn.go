// SPDX-License-Identifier: Apache-2.0

package pgtest

import (
	"fmt"
	"net/url"
)

// pgxDSN swaps the database name in a postgres:// URL.
func pgxDSN(base, database string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("pgtest: dsn: %w", err)
	}
	u.Path = "/" + database
	return u.String(), nil
}

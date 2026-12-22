package grafanasecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Adapted from github/path.go in openbao-plugin-secrets-github (Apache-2.0).
// See NOTICE.

// knownFieldsOnly wraps an operation and refuses fields the path does not
// have. The framework ignores them, which would hide a typing mistake.
func knownFieldsOnly(next framework.OperationFunc) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
		var unknown []string

		for name := range req.Data {
			if _, ok := d.Schema[name]; !ok {
				unknown = append(unknown, name)
			}
		}

		if len(unknown) > 0 {
			slices.Sort(unknown)

			return nil, badRequest("unknown field: %s", strings.Join(unknown, ", "))
		}

		return next(ctx, req, d)
	}
}

func badRequest(format string, args ...any) error {
	return logical.CodedError(http.StatusBadRequest, fmt.Sprintf(format, args...))
}

func isBadRequest(err error) bool {
	var coded logical.HTTPCodedError

	return errors.As(err, &coded) && coded.Code() == http.StatusBadRequest
}

// sentFields returns which of the names the request holds.
func sentFields(d *framework.FieldData, names ...string) []string {
	var sent []string

	for _, name := range names {
		if _, ok := d.Raw[name]; ok {
			sent = append(sent, name)
		}
	}

	return sent
}

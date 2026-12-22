package grafanasecrets

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	pathInfoPattern = "info"
	projectName     = "openbao-plugin-secrets-grafana"
	projectDocs     = "https://github.com/rknightion/openbao-plugin-secrets-grafana"
)

func (b *backend) pathInfo() *framework.Path {
	return &framework.Path{
		Pattern: pathInfoPattern,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.infoRead},
		},
		HelpSynopsis: "Show which build of the plugin is running. Needs no token.",
	}
}

func (b *backend) infoRead(context.Context, *logical.Request, *framework.FieldData) (*logical.Response, error) {
	return &logical.Response{Data: map[string]any{
		"project_name":   projectName,
		"project_docs":   projectDocs,
		"build_version":  b.version,
		"build_revision": b.commit,
	}}, nil
}

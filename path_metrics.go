package grafanasecrets

import (
	"bytes"
	"context"
	"net/http"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/common/expfmt"
)

const pathMetricsPattern = "metrics"

func (b *backend) pathMetrics() *framework.Path {
	return &framework.Path{
		Pattern: pathMetricsPattern,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.metricsRead},
		},
		HelpSynopsis: "Show this mount's metrics in the Prometheus text format. Needs no token.",
	}
}

func (b *backend) metricsRead(context.Context, *logical.Request, *framework.FieldData) (*logical.Response, error) {
	families, err := b.metrics.registry.Gather()
	if err != nil {
		return nil, err
	}

	format := expfmt.NewFormat(expfmt.TypeTextPlain)

	var body bytes.Buffer

	encoder := expfmt.NewEncoder(&body, format)
	for _, family := range families {
		if err := encoder.Encode(family); err != nil {
			return nil, err
		}
	}

	return &logical.Response{Data: map[string]any{
		logical.HTTPContentType: string(format),
		logical.HTTPStatusCode:  http.StatusOK,
		logical.HTTPRawBody:     body.Bytes(),
	}}, nil
}

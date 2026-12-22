// Command openbao-plugin-secrets-grafana is the plugin binary that OpenBao runs.
package main

import (
	"fmt"
	"os"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/plugin"

	grafanasecrets "github.com/rknightion/openbao-plugin-secrets-grafana"
)

// Set by the release build with -ldflags -X.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		// Before the plugin protocol starts, so stdout is free.
		_, _ = fmt.Fprintf(os.Stdout, "openbao-plugin-secrets-grafana %s (commit %s)\n", version, commit)

		return
	}

	err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: grafanasecrets.NewFactory(version, commit),
	})
	if err != nil {
		hclog.New(&hclog.LoggerOptions{}).Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}

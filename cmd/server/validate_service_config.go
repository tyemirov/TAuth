package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/tyemirov/tauth/internal/appconfig"
)

func newValidateServiceConfigCommand() *cobra.Command {
	return &cobra.Command{Use: "validate-service-config FILE", Short: "Validate service settings without opening the control database", Args: cobra.ExactArgs(1), RunE: func(command *cobra.Command, arguments []string) error {
		if _, err := appconfig.LoadConfig(arguments[0]); err != nil {
			return err
		}
		_, err := fmt.Fprintln(command.OutOrStdout(), `{"valid":true,"contract":"service-configuration"}`)
		return err
	}}
}

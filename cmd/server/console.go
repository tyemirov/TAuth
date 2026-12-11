package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/tyemirov/tauth/internal/appconfig"
	"github.com/tyemirov/tauth/internal/controlplane"
	"github.com/tyemirov/tauth/internal/databasemigration"
	"github.com/tyemirov/tauth/internal/tenants"
	"gopkg.in/yaml.v3"
)

func newConsoleBootstrapCommand() *cobra.Command {
	var tenantFile, providerFile string
	command := &cobra.Command{Use: "console-bootstrap", Short: "Create the reserved console tenant or configure its sign-in providers", Args: cobra.NoArgs, RunE: func(command *cobra.Command, _ []string) error {
		configPath, err := resolveConfigPath(command)
		if err != nil {
			return err
		}
		config, err := appconfig.LoadConfig(configPath)
		if err != nil {
			return err
		}
		if err := configureConsole(command.Context(), config.Server, tenantFile, providerFile); err != nil {
			return err
		}
		_, err = fmt.Fprintln(command.OutOrStdout(), `{"console_tenant_id":"tauth-console","state":"ready"}`)
		return err
	}}
	command.Flags().StringVar(&tenantFile, "tenant-file", "", "Console tenant configuration file")
	command.Flags().StringVar(&providerFile, "provider-file", "", "Private console provider profile for an existing console")
	command.MarkFlagsOneRequired("tenant-file", "provider-file")
	command.MarkFlagsMutuallyExclusive("tenant-file", "provider-file")
	return command
}

func configureConsole(ctx context.Context, server appconfig.ServerSettings, tenantFile, providerFile string) error {
	if providerFile != "" {
		var profile controlplane.ConsoleProviderProfile
		if err := readConsoleYAML(providerFile, &profile); err != nil {
			return err
		}
		if err := databasemigration.Verify(ctx, server.DatabaseURL); err != nil {
			return err
		}
		store, err := controlplane.OpenExisting(ctx, server.DatabaseURL, server.TenantEncryptionKey)
		if err != nil {
			return err
		}
		defer store.Close()
		return store.ConfigureConsoleProviders(ctx, profile)
	}
	var tenant tenants.FileTenant
	if err := readConsoleYAML(tenantFile, &tenant); err != nil {
		return err
	}
	if err := databasemigration.Initialize(ctx, server.DatabaseURL); err != nil {
		return err
	}
	store, err := controlplane.Open(ctx, server.DatabaseURL, server.TenantEncryptionKey)
	if err != nil {
		return err
	}
	defer store.Close()
	return store.Bootstrap(ctx, tenant)
}

func readConsoleYAML(path string, destination any) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("console.bootstrap.read: %w", err)
	}
	defer file.Close()
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if decoder.Decode(destination) != nil || decoder.Decode(new(yaml.Node)) != io.EOF {
		return errors.New("console.bootstrap.decode: expected one YAML document with supported console configuration fields")
	}
	return nil
}

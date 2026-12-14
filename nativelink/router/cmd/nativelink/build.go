package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strconv"

	"github.com/baby666666/test/nativelink/router/internal/builder"
)

func build(args []string) error {
	f := flag.NewFlagSet("build", flag.ContinueOnError)
	target := f.String("target", "router", "fixed build target: router, android or ios")
	config := f.String("config", "", "private build-service settings; default is separate for each target")
	phoneSettings := f.String("phone-settings", "/etc/mnt/ikuai/nativelink/settings.json", "local phone-service settings")
	if err := f.Parse(args); err != nil {
		return err
	}
	defaultConfig, err := builder.DefaultConfigFor(*target)
	if err != nil {
		return err
	}
	if *config == "" {
		*config = defaultConfig
	}
	args = f.Args()
	if len(args) == 0 {
		return errors.New("build commands: config, configure (JSON stdin), jobs, start (JSON stdin), status JOB, log JOB OFFSET, download JOB ARTIFACT")
	}
	write := func(v any, err error) error {
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	if args[0] == "config" && len(args) == 1 {
		value, err := builder.Inspect(*config)
		if err != nil {
			return err
		}
		value.Kind, value.RecipeID = *target, builder.RecipeFor(*target)
		value.BindingAvailable = *target != "router" && mobileBindingAvailable(*phoneSettings)
		return write(value, nil)
	}
	if args[0] == "configure" && len(args) == 1 {
		var input builder.ConfigInput
		if err := builder.Decode(os.Stdin, &input); err != nil {
			return err
		}
		value, err := builder.Configure(*config, input)
		if err != nil {
			return err
		}
		value.Kind, value.RecipeID = *target, builder.RecipeFor(*target)
		return write(value, nil)
	}
	cfg, err := builder.Load(*config)
	if err != nil {
		return errors.New("build service is not configured or its private settings cannot be read")
	}
	client, err := builder.NewTarget(cfg, *target)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx := context.Background()
	switch args[0] {
	case "jobs":
		if len(args) == 1 {
			result, err := client.Jobs(ctx)
			if err != nil {
				return err
			}
			if *target != "router" {
				result = cleanupFailedMobileJobs(result, true, *config, cfg.URL, *target, *phoneSettings)
			}
			return write(result, nil)
		}
	case "start":
		if len(args) == 1 {
			if *target != "router" {
				var input struct {
					builder.StartInput
					Activation string `json:"activation"`
					Mode       string `json:"mode,omitempty"`
				}
				if err := builder.Decode(os.Stdin, &input); err != nil {
					return err
				}
				if input.Kind != *target {
					return errors.New("build request kind does not match the selected target")
				}
				if err := builder.ValidateMobileRequest(input.StartInput, input.Activation, input.Mode); err != nil {
					return err
				}
				if input.Activation == "generic" {
					return write(client.StartMobile(ctx, input.StartInput, "generic", nil, 0))
				}
				bootstrap, expires, err := builder.CachedBootstrap(*config, cfg.URL, input.StartInput, input.Mode, func() (builder.Bootstrap, error) {
					return createMobileBootstrap(*phoneSettings, input.Mode)
				})
				if err != nil {
					return err
				}
				return write(client.StartMobile(ctx, input.StartInput, "router", &bootstrap, expires))
			}
			var input builder.StartInput
			if err := builder.Decode(os.Stdin, &input); err != nil {
				return err
			}
			return write(client.Start(ctx, input))
		}
	case "status":
		if len(args) == 2 {
			result, err := client.Status(ctx, args[1])
			if err != nil {
				return err
			}
			if *target != "router" {
				result = cleanupFailedMobileJobs(result, false, *config, cfg.URL, *target, *phoneSettings)
			}
			return write(result, nil)
		}
	case "log":
		if len(args) == 3 {
			offset, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				return errors.New("invalid log offset")
			}
			return write(client.Log(ctx, args[1], offset))
		}
	case "download":
		if len(args) == 3 {
			return write(client.Download(ctx, args[1], args[2]))
		}
	}
	return errors.New("invalid build command or arguments")
}

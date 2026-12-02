//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Microsoft/hcsshim/internal/guestboot"
	"github.com/urfave/cli"
)

var guestCommand = cli.Command{
	Name:  "guest",
	Usage: "Manage a JSON-configured bare SNP guest; no GCS or root disk",
	Subcommands: []cli.Command{
		guestAction("plan"), guestAction("start"), guestAction("status"),
		guestAction("stop"), guestAction("logs"), guestAction("serve"),
	},
}

func guestAction(action string) cli.Command {
	return cli.Command{
		Name:   action,
		Hidden: action == "serve",
		Flags: []cli.Flag{
			cli.StringFlag{Name: "config", Usage: "Guest JSON; relative paths resolve beside this file"},
			cli.StringFlag{Name: "state", Usage: "Session state directory"},
			cli.StringFlag{Name: "id", Hidden: true},
		},
		Action: func(c *cli.Context) error {
			if c.NArg() != 0 {
				return errors.New("unexpected guest command arguments")
			}
			root := c
			for root.Parent() != nil {
				root = root.Parent()
			}
			for _, flag := range root.GlobalFlagNames() {
				if c.GlobalIsSet(flag) && flag != "debug" {
					return fmt.Errorf("guest launch uses JSON configuration, not global --%s", flag)
				}
			}
			if action == "plan" || action == "start" {
				if c.String("config") == "" || c.IsSet("id") {
					return errors.New("guest plan/start requires --config FILE and optional --state DIRECTORY")
				}
				plan, err := guestboot.LoadPlan(c.String("config"), c.String("state"))
				if err != nil {
					return err
				}
				if action == "plan" {
					return json.NewEncoder(c.App.Writer).Encode(plan)
				}
				state, err := guestboot.Start(plan)
				if err != nil {
					return err
				}
				return json.NewEncoder(c.App.Writer).Encode(state)
			}
			if c.String("state") == "" || c.IsSet("config") || (action != "serve" && c.IsSet("id")) {
				return errors.New("guest status/stop/logs requires --state DIRECTORY; saved sessions do not reload image configuration")
			}
			if action == "serve" {
				return guestboot.Serve(c.String("state"), c.String("id"))
			}
			var state *guestboot.Session
			var err error
			if action == "stop" {
				state, err = guestboot.Stop(c.String("state"))
			} else {
				state, err = guestboot.Status(c.String("state"))
			}
			if err != nil {
				return err
			}
			if action == "logs" {
				file, err := os.Open(state.Console)
				if err != nil {
					return err
				}
				defer file.Close()
				_, err = io.Copy(c.App.Writer, file)
				return err
			}
			return json.NewEncoder(c.App.Writer).Encode(state)
		},
	}
}

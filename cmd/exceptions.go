package main

import (
	"fmt"
	"strings"

	"github.com/Flecksis/rkn-guard/internal/logger"
	"github.com/Flecksis/rkn-guard/internal/service"
	"github.com/spf13/cobra"
)

func newExceptionsCommand() *cobra.Command {
	cmd := newTrafficRulesCommand("exceptions", "", "Исключений нет.", "Исключения применены и сохранены.")
	cmd.Short = "Исключения для IP, подсетей и ASN"
	return cmd
}

func newBansCommand() *cobra.Command {
	cmd := newTrafficRulesCommand("bans", "drop", "Банов по правилам нет.", "Баны применены и сохранены.")
	cmd.Short = "Баны по IP, подсетям, ASN и портам"
	return cmd
}

func newTrafficRulesCommand(name, ruleAction, empty, saved string) *cobra.Command {
	return &cobra.Command{Use: name + " list | add TARGET [tcp|udp PORTS] | delete TARGET [tcp|udp PORTS] | refresh ASN [tcp|udp PORTS]", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if err := service.NewInstallerService(logger.Global().Logger).CheckRootPrivileges(); err != nil {
			return err
		}
		lock, err := service.AcquireLock()
		if err != nil {
			return err
		}
		defer lock.Close()
		if args[0] == "list" && len(args) == 1 {
			entries, err := service.LoadExceptions(service.ExceptionsPath)
			if err != nil {
				return err
			}
			printTrafficRules(cmd, entries, ruleAction, empty)
			return nil
		}
		entry, err := parseTrafficRuleArgs(args, ruleAction)
		if err != nil {
			return err
		}
		commands := service.NewCommandService(logger.Global().Logger)
		state, err := service.LoadFirewall()
		if err != nil {
			return err
		}
		rules := ""
		if state.Backend == "iptables" {
			rules, err = commands.RunOutput("iptables", "-w", "-S", "SCANNERS-BLOCK")
			if err != nil {
				return err
			}
		}
		firewall := service.NewIptablesService(logger.Global().Logger, commands, strings.Contains(rules, "-j LOG"))
		if err := firewall.ChangeException(args[0], entry); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), saved)
		return nil
	}}
}

func printTrafficRules(cmd *cobra.Command, entries []service.Exception, action, empty string) {
	found := false
	for _, entry := range entries {
		if (entry.Action == "drop") != (action == "drop") {
			continue
		}
		found = true
		if entry.PortSpec() == "" {
			fmt.Fprintln(cmd.OutOrStdout(), entry.IP)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n", entry.IP, entry.Protocol, entry.PortSpec())
		}
	}
	if !found {
		fmt.Fprintln(cmd.OutOrStdout(), empty)
	}
}

func parseTrafficRuleArgs(args []string, ruleAction string) (service.Exception, error) {
	if (len(args) != 2 && len(args) != 4) || (args[0] != "add" && args[0] != "delete" && args[0] != "refresh") {
		return service.Exception{}, fmt.Errorf("укажите add, delete или refresh и источник. Для отдельных портов добавьте TCP/UDP и порты")
	}
	protocol, ports := "", ""
	if len(args) == 4 {
		protocol, ports = args[2], args[3]
		if protocol == "" || ports == "" {
			return service.Exception{}, fmt.Errorf("укажите протокол и порты или опустите оба параметра")
		}
	}
	entry, err := service.ParseException(args[1], protocol, ports)
	entry.Action = ruleAction
	return entry, err
}

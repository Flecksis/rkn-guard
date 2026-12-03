package service

import (
	"errors"
	"fmt"
	"strings"
)

func rollbackUFW(cmd firewallCommands, reload bool, restoreFiles func() error) error {
	err := restoreFiles()
	if err != nil {
		err = fmt.Errorf("restore UFW files: %w", err)
	}
	if reload {
		if applyErr := applyUFW(cmd); applyErr != nil {
			err = errors.Join(err, fmt.Errorf("UFW rollback reload failed: %w", applyErr))
		}
	}
	return err
}

type firewallCommands interface {
	Run(string, ...string) error
	RunOutput(string, ...string) (string, error)
}

// Ошибка проверки должна запустить откат в saveWithUFW.
func verifyUFWJumps(cmd firewallCommands) error {
	for _, rule := range []struct{ binary, chain string }{
		{"iptables", "ufw-before-input"},
		{"ip6tables", "ufw6-before-input"},
	} {
		output, err := cmd.RunOutput(rule.binary, "-S", rule.chain)
		if err != nil {
			return fmt.Errorf("verify %s jump: %w", rule.binary, err)
		}
		first := ""
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-A ") {
				first = line
				break
			}
		}
		if first != "-A "+rule.chain+" -j "+chainName {
			return fmt.Errorf("%s: SCANNERS-BLOCK is not the first rule", rule.chain)
		}
	}
	return nil
}

func requireActiveUFW(cmd firewallCommands) error {
	status, err := cmd.RunOutput("ufw", "status")
	if err != nil {
		return fmt.Errorf("не удалось проверить состояние UFW: %w", err)
	}
	if !strings.Contains(status, "Status: active") {
		return fmt.Errorf("UFW установлен, но выключен. Для новой установки выберите nftables. Для существующей установки проверьте настройки UFW перед повторной установкой")
	}
	return nil
}

func applyUFW(cmd firewallCommands) error {
	if err := cmd.Run("ufw", "reload"); err != nil {
		return fmt.Errorf("apply UFW rules: %w", err)
	}
	status, err := cmd.RunOutput("ufw", "status")
	if err != nil {
		return fmt.Errorf("verify UFW: %w", err)
	}
	if !strings.Contains(status, "Status: active") {
		return fmt.Errorf("UFW is not active after applying rules")
	}
	return nil
}

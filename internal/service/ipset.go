package service

import (
	"fmt"

	"github.com/rs/zerolog"
)

const (
	ipsetV4Name = "SCANNERS-BLOCK-V4"
	ipsetV6Name = "SCANNERS-BLOCK-V6"
)

// IpsetService управляет наборами ipset.
type IpsetService struct {
	logger   zerolog.Logger
	cmdSvc   *CommandService
	ipsetCmd *IpsetCommandService
}

// NewIpsetService создаёт сервис управления ipset.
func NewIpsetService(logger zerolog.Logger, cmdSvc *CommandService) *IpsetService {
	return &IpsetService{
		logger:   logger,
		cmdSvc:   cmdSvc,
		ipsetCmd: NewIpsetCommandService(logger, cmdSvc),
	}
}

// Restore восстанавливает наборы из файла.
func (s *IpsetService) Restore(path string) error {
	s.logger.Info().Str("path", path).Msg("Загрузка конфигурации ipset")

	if err := s.ipsetCmd.Restore(path); err != nil {
		return fmt.Errorf("failed to restore ipset: %w", err)
	}

	s.logger.Info().Str("path", path).Msg("Конфигурация ipset загружена")
	return nil
}

func useNativeIPTablesRestore(cmd *CommandService) bool {
	return getDistroType() == "redhat" && !cmd.CommandExists("ufw") && !cmd.CommandExists("netfilter-persistent")
}

// CreateRestoreService сохраняет сервис восстановления при загрузке.
func (s *IpsetService) CreateRestoreService(logging bool) error {
	template := IpsetRestoreServiceTemplate
	if useNativeIPTablesRestore(s.cmdSvc) {
		template = nativeIPTablesRestoreUnit(logging)
	}
	return s.writeRestoreService(IpsetRestoreServicePath, template)
}

func (s *IpsetService) writeRestoreService(path, template string) error {
	s.logger.Info().Msg("Создание systemd сервиса для загрузки конфигурации ipset")

	if err := atomicWriteFile(path, []byte(template), 0644); err != nil {
		return fmt.Errorf("failed to create systemd service: %w", err)
	}
	s.logger.Info().Str("path", IpsetRestoreServicePath).Msg("Создан systemd сервис")

	// Просим systemd перечитать файлы сервисов.
	if err := s.cmdSvc.DaemonReload(); err != nil {
		return fmt.Errorf("не удалось перечитать службы systemd: %w", err)
	}

	// Включаем автозапуск сервиса.
	if err := s.cmdSvc.EnableService("antiscan-ipset-restore.service"); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	s.logger.Info().Msg("Сервис systemd успешно включен")

	s.logger.Info().Msg("Сервис восстановления включён")
	return nil
}

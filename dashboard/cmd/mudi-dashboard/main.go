package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/auth"
	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/config"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/rules"
	"zero-mudi7/dashboard/internal/server"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "mudi-dashboard startup error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	redactor := redact.NewRedactor(cfg.AppSecretKey, cfg.DashboardPassword)
	logger := redact.NewLogger(os.Stdout, cfg.LogLevel, redactor)

	vault, err := crypto.InitVault(cfg.DataDir, cfg.AppSecretKey)
	if err != nil {
		return err
	}

	sqlDB, err := db.Open(cfg.DataDir, vault)
	if err != nil {
		return err
	}
	defer func() { _ = sqlDB.Close() }()

	broker := events.NewBroker()
	authMgr, err := auth.NewManager(sqlDB, vault, cfg.DashboardPassword, cfg.AuthDisabled, cfg.ResetDashboardPassword, broker, redactor, logger)
	if err != nil {
		return err
	}

	credSvc := credentials.NewService(sqlDB, vault, redactor)
	credHandler := credentials.NewHandler(credSvc, redactor)

	connector, err := router.NewConnector(
		sqlDB,
		credSvc,
		broker,
		redactor,
		logger,
		router.DefaultConnectorConfig(cfg.SwitchReconnectGraceSeconds),
	)
	if err != nil {
		return err
	}

	scheduler := router.NewScheduler(connector, broker, router.SchedulerConfig{})
	inboundWH, err := router.NewInboundWebhook(sqlDB, vault, redactor)
	if err != nil {
		return err
	}
	routerHandler := router.NewHandler(connector, inboundWH)

	cellCollector := cellular.NewCollector(connector, scheduler, broker, redactor)
	cellCollector.SetLogger(logger)
	cellHandler := cellular.NewHandler(cellCollector)

	scheduler.SetCallbacks(
		func(ctx context.Context) {
			_, _ = cellCollector.PollFast(ctx)
		},
		func(ctx context.Context) {
			_, _ = cellCollector.PollSlowQoS(ctx)
		},
	)

	smsStore := sms.NewStore(sqlDB)
	smsSyncer := sms.NewSyncer(smsStore, connector, cellCollector, broker, redactor, logger, 5*time.Second, cfg.AutomationMaxSMSAge)
	smsSender := sms.NewSender(smsStore, connector, cellCollector, broker, redactor, smsSyncer)
	smsHandler := sms.NewHandler(smsStore, smsSyncer, smsSender)

	inboundWH.SetOnWakeup(func() {
		smsSyncer.TriggerSync()
	})

	ruleStore := rules.NewStore(sqlDB)
	webhooksSvc := webhooks.NewService(sqlDB, vault, redactor)
	webhooksSvc.SetRefLookup(ruleStore)
	webhooksHandler := webhooks.NewHandler(webhooksSvc, redactor)

	refMutationMu := &sync.Mutex{}
	credSvc.SetMutationLock(refMutationMu)
	webhooksSvc.SetMutationLock(refMutationMu)

	cellCollector.SetSwitchAuditHook(func(kind string, _ int, _ int, outcome cellular.SwitchOutcome) {
		status := "success"
		if !outcome.OK {
			status = "failed"
		}
		_ = ruleStore.InsertAudit(rules.AuditEntry{
			ExecutionID: uuid.NewString(),
			TriggerType: rules.TriggerTypeManualControl,
			TriggerRef:  "",
			RuleName:    "manual_control",
			ActionType:  kind,
			Status:      status,
			DurationMS:  outcome.DurationMS,
			ErrorCode:   outcome.ErrorCode,
		})
	})

	shellRunner := rules.NewShellRunnerWithLimit(connector, credSvc, cfg.ShellMaxOutputBytes)
	ruleEngine := rules.NewEngine(ruleStore, smsStore, credSvc, webhooksSvc, connector, cellCollector, smsSender, shellRunner, broker, redactor, logger)
	cronSched := rules.NewCronScheduler(ruleStore, ruleEngine, broker, logger)
	ruleHandler := rules.NewHandler(ruleStore, ruleEngine, webhooksSvc, cronSched)
	ruleHandler.SetMutationLock(refMutationMu)

	webhooksSvc.SetOnInboundTrigger(ruleEngine.OnInboundWebhook)

	smsSyncer.SetAutomationHooks(
		func(ctx context.Context, msg sms.Message) {
			ruleEngine.EvaluateInbound(ctx, msg)
		},
		func(ctx context.Context, msg sms.Message) {
			ruleEngine.RecordStaleSkip(ctx, msg)
		},
	)

	handler, err := server.New(server.Handlers{
		Auth:                  authMgr,
		Broker:                broker,
		WebhookHandler:        inboundWH.HandleWebhook,
		InboundWebhookHandler: webhooksHandler.HandleInboundTrigger,
		RegisterAPI: func(apiMux *http.ServeMux) {
			credHandler.Register(apiMux)
			routerHandler.Register(apiMux)
			cellHandler.Register(apiMux)
			smsHandler.Register(apiMux)
			webhooksHandler.Register(apiMux)
			ruleHandler.Register(apiMux)
		},
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	webhooksSvc.SetBaseContext(ctx)
	connector.Start(ctx)
	scheduler.Start(ctx)
	smsSyncer.Start(ctx)
	cronSched.Start(ctx)

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting mudi7 dashboard server", "port", cfg.Port, "auth_disabled", cfg.AuthDisabled)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

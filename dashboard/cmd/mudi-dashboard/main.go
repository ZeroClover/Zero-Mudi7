package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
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
	"zero-mudi7/dashboard/internal/monitors"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
	"zero-mudi7/dashboard/internal/rules"
	"zero-mudi7/dashboard/internal/server"
	"zero-mudi7/dashboard/internal/sms"
	"zero-mudi7/dashboard/internal/webhooks"
)

type assembledApp struct {
	SQLDB       *sql.DB
	Handler     http.Handler
	Connector   *router.Connector
	Scheduler   *router.Scheduler
	SMSSyncer   *sms.Syncer
	CronSched   *rules.CronScheduler
	WebhooksSvc *webhooks.Service
	MonitorsMgr *monitors.Manager
}

func (a *assembledApp) Start(ctx context.Context) error {
	a.WebhooksSvc.SetBaseContext(ctx)
	a.Connector.Start(ctx)
	a.Scheduler.Start(ctx)
	a.SMSSyncer.Start(ctx)
	a.CronSched.Start(ctx)
	return a.MonitorsMgr.Start(ctx)
}

func (a *assembledApp) Close() error {
	if a.SQLDB != nil {
		return a.SQLDB.Close()
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "mudi-dashboard startup error: %v\n", err)
		os.Exit(1)
	}
}

func assembleApp(cfg config.Config, logger *slog.Logger, redactor *redact.Redactor) (*assembledApp, error) {
	vault, err := crypto.InitVault(cfg.DataDir, cfg.AppSecretKey)
	if err != nil {
		return nil, err
	}

	sqlDB, err := db.Open(cfg.DataDir, vault)
	if err != nil {
		return nil, err
	}
	closeDBOnErr := true
	defer func() {
		if closeDBOnErr {
			_ = sqlDB.Close()
		}
	}()

	broker := events.NewBroker()
	authMgr, err := auth.NewManager(sqlDB, vault, cfg.DashboardPassword, cfg.AuthDisabled, cfg.ResetDashboardPassword, broker, redactor, logger)
	if err != nil {
		return nil, err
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
		return nil, err
	}

	scheduler := router.NewScheduler(connector, broker, router.SchedulerConfig{})
	inboundWH, err := router.NewInboundWebhook(sqlDB, vault, redactor)
	if err != nil {
		return nil, err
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

	monitorsStore := monitors.NewStore(sqlDB)
	monitorsStore.SetRefLookup(ruleStore)

	refMutationMu := &sync.Mutex{}
	credSvc.SetMutationLock(refMutationMu)
	webhooksSvc.SetMutationLock(refMutationMu)
	monitorsStore.SetMutationLock(refMutationMu)

	monitorsMgr := monitors.NewManager(monitorsStore, connector, cellCollector, broker, redactor, logger)
	monitorsHandler := monitors.NewHandler(monitorsStore, monitorsMgr)
	cellCollector.AddSwitchLifecycleListener(monitorsMgr.HandleSwitchLifecycle)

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
	ruleEngine.SetMonitorLookup(monitorsMgr)
	cronSched := rules.NewCronScheduler(ruleStore, ruleEngine, broker, logger)
	ruleHandler := rules.NewHandler(ruleStore, ruleEngine, webhooksSvc, cronSched)
	ruleHandler.SetMutationLock(refMutationMu)
	ruleHandler.SetMonitorLookup(monitorsMgr)

	webhooksSvc.SetOnInboundTrigger(ruleEngine.OnInboundWebhook)
	monitorsMgr.SetOnMonitorEvent(ruleEngine.OnNetworkMonitor)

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
			monitorsHandler.Register(apiMux)
			ruleHandler.Register(apiMux)
		},
	})
	if err != nil {
		return nil, err
	}

	closeDBOnErr = false
	return &assembledApp{
		SQLDB:       sqlDB,
		Handler:     handler,
		Connector:   connector,
		Scheduler:   scheduler,
		SMSSyncer:   smsSyncer,
		CronSched:   cronSched,
		WebhooksSvc: webhooksSvc,
		MonitorsMgr: monitorsMgr,
	}, nil
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	redactor := redact.NewRedactor(cfg.AppSecretKey, cfg.DashboardPassword)
	logger := redact.NewLogger(os.Stdout, cfg.LogLevel, redactor)

	app, err := assembleApp(cfg, logger, redactor)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := app.Start(ctx); err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           app.Handler,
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

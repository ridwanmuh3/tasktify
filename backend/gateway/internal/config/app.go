package config

import (
	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"
	"github.com/ridwanmuh3/tasktify/pkg/config"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"google.golang.org/grpc"

	"github.com/ridwanmuh3/tasktify/gateway/internal/delivery/http/handler"
	"github.com/ridwanmuh3/tasktify/gateway/internal/delivery/http/middleware"
	"github.com/ridwanmuh3/tasktify/gateway/internal/delivery/http/route"
	"github.com/ridwanmuh3/tasktify/gateway/internal/model"
)

type BootstrapConfig struct {
	App             *fiber.App
	Log             *zap.SugaredLogger
	Validate        *validator.Validate
	Config          *viper.Viper
	AuthServiceConn *grpc.ClientConn
	TodoServiceConn *grpc.ClientConn
}

func Bootstrap(cfg *BootstrapConfig) {
	keysDir := cfg.Config.GetString("KEYS_DIR")
	if keysDir == "" {
		keysDir = "./keys"
	}

	algs := config.AllowedAlgs(cfg.Config)

	// Verification signer (production — narrow set)
	jwtUtil := config.InitJwtUtil(cfg.Config, cfg.Log, keysDir, algs, false)

	// Benchmark signer (all algorithms for benchmark endpoints)
	benchmarkAlgConfigs := config.LoadAlgConfigs(keysDir, config.SupportedAlgorithms, true, cfg.Log)
	benchmarkJWT := config.InitJwtUtil(cfg.Config, cfg.Log, keysDir, config.SupportedAlgorithms, true)

	// gRPC clients
	authClient := model.NewAuthServiceClient(cfg.AuthServiceConn)
	userClient := model.NewUserServiceClient(cfg.AuthServiceConn)
	taskClient := model.NewTaskServiceClient(cfg.TodoServiceConn)

	// middleware
	authMiddleware := middleware.NewAuthMiddleware(cfg.Log, jwtUtil)

	// handlers
	authHandler := handler.NewAuthHandler(cfg.Log, authClient)
	userHandler := handler.NewUserHandler(cfg.Log, userClient)
	taskHandler := handler.NewTaskHandler(cfg.Log, taskClient)
	benchmarkHandler := handler.NewBenchmarkHandler(cfg.Log, benchmarkJWT, benchmarkAlgConfigs)

	routeConfig := &route.RouteConfig{
		App:              cfg.App,
		Log:              cfg.Log,
		AuthHandler:      authHandler,
		UserHandler:      userHandler,
		TaskHandler:      taskHandler,
		BenchmarkHandler: benchmarkHandler,
		AuthMiddleware:   authMiddleware,
	}

	routeConfig.Setup()
}

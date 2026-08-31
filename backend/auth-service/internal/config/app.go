package config

import (
	"github.com/go-playground/validator/v10"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"gorm.io/gorm"

	"auth-service/internal/delivery/grpc/server"
	"auth-service/internal/model"
	"auth-service/internal/repository"
	"auth-service/internal/service"

	pkgconfig "github.com/ridwanmuh3/tasktify/pkg/config"
)

type BootstrapConfig struct {
	DB         *gorm.DB
	GrpcServer *grpc.Server
	Log        *zap.SugaredLogger
	Validate   *validator.Validate
	Config     *viper.Viper
}

func Bootstrap(cfg *BootstrapConfig) {
	keysDir := cfg.Config.GetString("KEYS_DIR")
	if keysDir == "" {
		keysDir = "./keys"
	}

	algs := pkgconfig.AllowedAlgs(cfg.Config)
	jwtUtil := pkgconfig.InitJwtUtil(cfg.Config, cfg.Log, keysDir, algs, true)

	// repositories
	userRepository := repository.NewUserRepository()

	// services
	authService := service.NewAuthService(cfg.DB, cfg.Validate, cfg.Log, userRepository, jwtUtil)
	userService := service.NewUserService(cfg.DB, cfg.Validate, cfg.Log, userRepository)

	// gRPC servers
	authServer := server.NewAuthServer(cfg.Log, authService)
	userServer := server.NewUserServer(cfg.Log, userService)

	model.RegisterAuthServiceServer(cfg.GrpcServer, authServer)
	model.RegisterUserServiceServer(cfg.GrpcServer, userServer)
	reflection.Register(cfg.GrpcServer)
}

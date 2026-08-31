package config

import (
	"github.com/go-playground/validator/v10"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"gorm.io/gorm"

	"todo-service/internal/delivery/grpc/server"
	"todo-service/internal/model"
	"todo-service/internal/repository"
	"todo-service/internal/service"
)

type BootstrapConfig struct {
	DB         *gorm.DB
	GrpcServer *grpc.Server
	Log        *zap.SugaredLogger
	Validate   *validator.Validate
	Config     *viper.Viper
}

func Bootstrap(cfg *BootstrapConfig) {
	// repositories
	taskRepository := repository.NewTaskRepository()

	// services
	taskService := service.NewTaskService(cfg.DB, cfg.Validate, cfg.Log, taskRepository)

	// gRPC Server
	taskServer := server.NewTaskServer(cfg.Log, taskService)

	model.RegisterTaskServiceServer(cfg.GrpcServer, taskServer)
	reflection.Register(cfg.GrpcServer)
}

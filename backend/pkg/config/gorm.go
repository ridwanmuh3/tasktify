package config

import (
	"fmt"
	"time"

	"github.com/spf13/viper"
	"go.uber.org/zap"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func NewDB(config *viper.Viper, log *zap.SugaredLogger) *gorm.DB {
	dsn := fmt.Sprintf(
		"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s TimeZone=Asia/Jakarta",
		config.GetString("DB_HOST"),
		config.GetString("DB_USER"),
		config.GetString("DB_PASSWORD"),
		config.GetString("DB_NAME"),
		config.GetString("DB_PORT"),
		config.GetString("DB_SSL_MODE"),
	)

	gormCustomLog := zap.NewStdLog(log.Desugar())

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: logger.New(gormCustomLog, logger.Config{
			SlowThreshold:             5 * time.Second,
			Colorful:                  false,
			IgnoreRecordNotFoundError: true,
			ParameterizedQueries:      true,
			LogLevel:                  logger.Warn,
		}),
	})
	if err != nil {
		log.Fatalf("failed to create gorm instance: %v", err)
	}

	conn, err := db.DB()
	if err != nil {
		log.Fatalf("failed to connect database: %v", err)
	}

	conn.SetMaxOpenConns(config.GetInt("DB_POOL_IDLE"))
	conn.SetMaxIdleConns(config.GetInt("DB_MAX_POOL"))
	conn.SetConnMaxLifetime(config.GetDuration("DB_MAX_LIFETIME"))

	return db
}

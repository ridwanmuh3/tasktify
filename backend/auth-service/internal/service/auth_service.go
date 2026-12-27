package service

import (
	"context"
	"fmt"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/ridwanmuh3/tasktify/pkg/config"
	"github.com/ridwanmuh3/tasktify/pkg/utils/jwtutils"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"

	"auth-service/internal/entity"
	"auth-service/internal/repository"
)

type RuntimeStats struct {
	MemoryAllocKB float64
	MemorySysKB   float64
	CPUPct        float64
}

type TokenGenerationTimings struct {
	AccessTokenMs  float64
	RefreshTokenMs float64
	TotalMs        float64
}

var runtimeStatsState struct {
	sync.Mutex
	lastWall time.Time
	lastCPU  float64
}

type AuthService struct {
	db             *gorm.DB
	validate       *validator.Validate
	log            *zap.SugaredLogger
	userRepository *repository.UserRepository
	jwtUtil        jwtutils.JwtUtil
}

func NewAuthService(
	db *gorm.DB,
	validate *validator.Validate,
	log *zap.SugaredLogger,
	userRepository *repository.UserRepository,
	jwtUtil jwtutils.JwtUtil,
) *AuthService {
	return &AuthService{
		db:             db,
		validate:       validate,
		log:            log,
		userRepository: userRepository,
		jwtUtil:        jwtUtil,
	}
}

// SignIn returns access and refresh tokens with JWT-generation timings isolated from DB lookup and bcrypt.
func (s *AuthService) SignIn(ctx context.Context, email, password, algorithm string) (string, string, TokenGenerationTimings, RuntimeStats, error) {
	db := s.db.WithContext(ctx)

	user := new(entity.User)
	if err := s.userRepository.GetByEmail(db, email, user); err != nil {
		s.log.Warnf("user not found with email %s: %v", email, err)
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid email or password")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password)); err != nil {
		s.log.Warnf("invalid password for email %s", email)
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid email or password")
	}

	accessToken, refreshToken, timings, err := s.signTokenPair(user, algorithm)
	if err != nil {
		s.log.Errorf("failed to generate token pair: %v", err)
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Internal, "failed to generate token")
	}

	return accessToken, refreshToken, timings, collectRuntimeStats(), nil
}

func (s *AuthService) RefreshToken(ctx context.Context, userID, refreshToken string) (string, string, TokenGenerationTimings, RuntimeStats, error) {
	return s.RefreshTokenWithAlgorithm(ctx, userID, refreshToken, "")
}

func (s *AuthService) RefreshTokenWithAlgorithm(ctx context.Context, userID, refreshToken, requestedAlg string) (string, string, TokenGenerationTimings, RuntimeStats, error) {
	if refreshToken == "" {
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.InvalidArgument, "refresh token required")
	}

	claims, err := s.jwtUtil.Parse(refreshToken)
	if err != nil {
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid refresh token")
	}
	if claims.TokenUse != jwtutils.TokenUseRefresh {
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid refresh token")
	}

	if userID != "" {
		parsedID, err := uuid.Parse(userID)
		if err != nil {
			return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.InvalidArgument, "invalid user id")
		}
		if parsedID != claims.UserID {
			return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "refresh token user mismatch")
		}
	}

	db := s.db.WithContext(ctx)
	user := new(entity.User)
	if err := s.userRepository.GetById(db, claims.UserID, user); err != nil {
		s.log.Warnf("refresh token user not found with id %s: %v", claims.UserID, err)
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid refresh token")
	}

	tokenHeaderAlg, err := jwtutils.AlgorithmFromToken(refreshToken)
	if err != nil {
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Unauthenticated, "invalid refresh token")
	}

	// Preserve internal signer profile (e.g. FN-DSA-Precomputed-512 vs FN-DSA-512)
	// only when it maps to the same canonical JWS alg as the verified refresh token.
	algorithm := tokenHeaderAlg
	if requestedAlg != "" {
		if jwtutils.HeaderAlgForConfigAlg(requestedAlg) != tokenHeaderAlg {
			return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.InvalidArgument, "refresh algorithm does not match token algorithm")
		}
		algorithm = requestedAlg
	}

	accessToken, newRefreshToken, timings, err := s.signTokenPair(user, algorithm)
	if err != nil {
		s.log.Errorf("failed to refresh token pair: %v", err)
		return "", "", TokenGenerationTimings{}, RuntimeStats{}, status.Error(codes.Internal, "failed to generate token")
	}

	return accessToken, newRefreshToken, timings, collectRuntimeStats(), nil
}

func (s *AuthService) signTokenPair(user *entity.User, algorithm string) (string, string, TokenGenerationTimings, error) {
	var timings TokenGenerationTimings

	accessStart := time.Now()
	accessToken, err := s.jwtUtil.Sign(&jwtutils.JWTPayload{
		UserID:    user.Id,
		Email:     user.Email,
		Algorithm: algorithm,
		TokenUse:  jwtutils.TokenUseAccess,
	})
	timings.AccessTokenMs = config.DurationToMs(time.Since(accessStart))
	if err != nil {
		return "", "", timings, fmt.Errorf("sign access token: %w", err)
	}

	refreshStart := time.Now()
	refreshToken, err := s.jwtUtil.Sign(&jwtutils.JWTPayload{
		UserID:    user.Id,
		Email:     user.Email,
		Algorithm: algorithm,
		TokenUse:  jwtutils.TokenUseRefresh,
	})
	timings.RefreshTokenMs = config.DurationToMs(time.Since(refreshStart))
	timings.TotalMs = timings.AccessTokenMs + timings.RefreshTokenMs
	if err != nil {
		return "", "", timings, fmt.Errorf("sign refresh token: %w", err)
	}

	return accessToken, refreshToken, timings, nil
}

func (s *AuthService) Verify(ctx context.Context, token string) error {
	_, err := s.jwtUtil.Parse(token)
	if err != nil {
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	return nil
}

func collectRuntimeStats() RuntimeStats {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	stats := RuntimeStats{
		MemoryAllocKB: config.BytesToKB(mem.Alloc),
		MemorySysKB:   config.BytesToKB(mem.Sys),
	}

	now := time.Now()
	cpuSeconds := readGoCPUSeconds()

	runtimeStatsState.Lock()
	defer runtimeStatsState.Unlock()

	if !runtimeStatsState.lastWall.IsZero() {
		wallSeconds := now.Sub(runtimeStatsState.lastWall).Seconds()
		cpuDelta := cpuSeconds - runtimeStatsState.lastCPU
		if wallSeconds > 0 && cpuDelta >= 0 {
			stats.CPUPct = (cpuDelta / wallSeconds / float64(runtime.GOMAXPROCS(0))) * 100
		}
	}
	runtimeStatsState.lastWall = now
	runtimeStatsState.lastCPU = cpuSeconds

	return stats
}

func readGoCPUSeconds() float64 {
	samples := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindFloat64 {
		return 0
	}
	return samples[0].Value.Float64()
}



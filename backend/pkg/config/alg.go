package config

import (
	"strings"

	"github.com/ridwanmuh3/tasktify/pkg/utils/jwtutils"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

// SupportedAlgorithms is the canonical list of JWT algorithms for multi-algorithm
// signing/verification. HS256/RS256/ES256 are classical baselines kept alongside
// the PQC profiles for adversarial + performance comparison.
var SupportedAlgorithms = []string{
	"FN-DSA-512",
	"FN-DSA-Precomputed-512",
	"Falcon-512",
	"Falcon-Precomputed-512",
	"HS256",
	"RS256",
	"ES256",
	"EdDSA",
}

// AllowedAlgs reads JWT_ALLOWED_ALGS (comma-separated) and returns the parsed
// list. Falls back to SupportedAlgorithms when the env var is empty.
func AllowedAlgs(config *viper.Viper) []string {
	raw := config.GetString("JWT_ALLOWED_ALGS")
	if raw == "" {
		return SupportedAlgorithms
	}
	var algs []string
	for _, a := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(a); t != "" {
			algs = append(algs, t)
		}
	}
	if len(algs) == 0 {
		return SupportedAlgorithms
	}
	return algs
}

// InitJwtUtil creates a MultiAlgJwtUtil from viper config values.
func InitJwtUtil(config *viper.Viper, log *zap.SugaredLogger, keysDir string, algs []string, signMode bool) jwtutils.JwtUtil {
	algConfigs, err := jwtutils.LoadAllAlgConfigs(keysDir, algs, signMode)
	if err != nil {
		log.Fatalf("failed to load algorithm configs: %v", err)
	}

	defaultAlg := config.GetString("JWT_DEFAULT_ALG")
	if defaultAlg == "" {
		defaultAlg = "FN-DSA-Precomputed-512"
	}

	return jwtutils.NewMultiAlgJwtUtil(
		config.GetString("JWT_ISSUER"),
		config.GetString("JWT_AUDIENCE"),
		config.GetInt("JWT_TOKEN_DURATION"),
		defaultAlg,
		algConfigs,
	)
}

// LoadAlgConfigs loads algorithm configs without creating a JwtUtil.
// Useful for gateway benchmark signer which needs raw configs.
func LoadAlgConfigs(keysDir string, algs []string, signMode bool, log *zap.SugaredLogger) map[string]*jwtutils.AlgConfig {
	configs, err := jwtutils.LoadAllAlgConfigs(keysDir, algs, signMode)
	if err != nil {
		log.Fatalf("failed to load algorithm configs: %v", err)
	}
	return configs
}

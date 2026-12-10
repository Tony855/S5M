package app

import (
	"os"
)

type Config struct {
	Addr string
	DatabaseURL string
	ConfigPath string
	BackupDir string
	JWTSecret string
	AdminUser string
	AdminPass string
	MihomoAPI string
	MihomoSecret string
	MihomoConfigPath string
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" { return v }
	return def
}

func LoadEnv() Config {
	configPath := env("S5M_CONFIG", "/data/s5m-next/config.yaml")
	return Config{
		Addr: env("S5M_ADDR",":80"),
		DatabaseURL: os.Getenv("S5M_DATABASE_URL"),
		ConfigPath: configPath,
		BackupDir: env("S5M_BACKUP","/data/s5m-next/backups"),
		JWTSecret: os.Getenv("S5M_JWT_SECRET"),
		AdminUser: env("S5M_ADMIN_USER","admin"),
		AdminPass: os.Getenv("S5M_ADMIN_PASSWORD"),
		MihomoAPI: env("MIHOMO_API","http://127.0.0.1:9090"),
		MihomoSecret: os.Getenv("MIHOMO_SECRET"),
		MihomoConfigPath: env("MIHOMO_CONFIG_PATH", configPath),
	}
}

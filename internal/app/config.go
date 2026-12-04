package app

import (
	"crypto/rand"
	"encoding/hex"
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

func randomHex(n int) string {
	b := make([]byte,n)
	if _,err:=rand.Read(b);err!=nil { panic("unable to generate cryptographic secret: "+err.Error()) }
	return hex.EncodeToString(b)
}

func LoadEnv() Config {
	return Config{
		Addr: env("S5M_ADDR",":80"),
		DatabaseURL: os.Getenv("S5M_DATABASE_URL"),
		ConfigPath: env("S5M_CONFIG","/data/s5m-next/config.yaml"),
		BackupDir: env("S5M_BACKUP","/data/s5m-next/backups"),
		JWTSecret: os.Getenv("S5M_JWT_SECRET"),
		AdminUser: env("S5M_ADMIN_USER","admin"),
		AdminPass: os.Getenv("S5M_ADMIN_PASSWORD"),
		MihomoAPI: env("MIHOMO_API","http://127.0.0.1:9090"),
		MihomoSecret: os.Getenv("MIHOMO_SECRET"),
		MihomoConfigPath: env("MIHOMO_CONFIG_PATH","/app/config.yaml"),
	}
}

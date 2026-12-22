package main
import ("crypto/rsa"; "crypto/rand"; "crypto/tls"; "crypto/mlkem")
const keySize = 3072
func main() {
	k, _ := rsa.GenerateKey(rand.Reader, keySize)
	_ = &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	dk, _ := mlkem.GenerateKey768()
}

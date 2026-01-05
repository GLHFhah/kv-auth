package main

import (
	"crypto/md5"
	"crypto/rsa"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/golang-jwt/jwt/v5"
)

type UsernamePassword struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type AuthHandlers struct {
	mu         sync.RWMutex
	passwords  map[string][16]byte
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
}

func NewAuthHandlers(privateKeyFile string, publicKeyFile string) *AuthHandlers {
	private, err := os.ReadFile(privateKeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	public, err := os.ReadFile(publicKeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	privateKey, err := jwt.ParseRSAPrivateKeyFromPEM(private)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	publicKey, err := jwt.ParseRSAPublicKeyFromPEM(public)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return &AuthHandlers{
		passwords:  make(map[string][16]byte),
		privateKey: privateKey,
		publicKey:  publicKey,
	}
}

func hashPassword(username, password string) [16]byte {
	return md5.Sum([]byte(username + password))
}

func (h *AuthHandlers) generateToken(username string) (string, error) {
	claims := jwt.MapClaims{
		"username": username,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(h.privateKey)
}

func (h *AuthHandlers) parseToken(tokenString string) (string, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return "", fmt.Errorf("")
		}
		return h.publicKey, nil
	})
	if err != nil {
		return "", err
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		if username, ok := claims["username"].(string); ok {
			return username, nil
		}
		return "", fmt.Errorf("")
	}
	return "", fmt.Errorf("")
}

func extractToken(req *http.Request) (string, error) {
	authHeader := req.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", fmt.Errorf("")
	}
	return strings.TrimPrefix(authHeader, prefix), nil
}

func (h *AuthHandlers) signup(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "signup can be done only with POST HTTP method")
		return
	}
	body := make([]byte, req.ContentLength)
	read, err := req.Body.Read(body)
	defer req.Body.Close()
	if read != int(req.ContentLength) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err != io.EOF {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "Error reading body: %v", err)
		return
	}
	creds := UsernamePassword{}
	err = json.Unmarshal(body, &creds)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "Error unmarshalling body: %v", err)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if _, exists := h.passwords[creds.Username]; exists {
		w.WriteHeader(http.StatusConflict)
		return
	}

	h.passwords[creds.Username] = hashPassword(creds.Username, creds.Password)

	token, err := h.generateToken(creds.Username)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Write([]byte(token))
}

func (h *AuthHandlers) login(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "login can be done only with POST HTTP method")
		return
	}
	body := make([]byte, req.ContentLength)
	read, err := req.Body.Read(body)
	defer req.Body.Close()
	if read != int(req.ContentLength) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err != io.EOF {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "Error reading body: %v", err)
		return
	}
	creds := UsernamePassword{}
	err = json.Unmarshal(body, &creds)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "Error unmarshalling body: %v", err)
		return
	}

	h.mu.RLock()
	storedHash, exists := h.passwords[creds.Username]
	h.mu.RUnlock()

	if !exists || storedHash != hashPassword(creds.Username, creds.Password) {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	token, err := h.generateToken(creds.Username)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Write([]byte(token))
}

func (h *AuthHandlers) whoami(w http.ResponseWriter, req *http.Request) {
	tokenString, err := extractToken(req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	username, err := h.parseToken(tokenString)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	h.mu.RLock()
	_, exists := h.passwords[username]
	h.mu.RUnlock()

	if !exists {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.Write([]byte("Hello, " + username))
}

func main() {
	privateKeyFile := flag.String("private", "", "path to private key file")
	publicKeyFile := flag.String("public", "", "path to public key file")
	port := flag.Int("port", 8091, "HTTP server port")
	flag.Parse()

	if port == nil {
		fmt.Fprintln(os.Stderr, "Port is required")
		os.Exit(1)
	}

	if privateKeyFile == nil || *privateKeyFile == "" {
		fmt.Fprintln(os.Stderr, "Please provide a path to private key file")
		os.Exit(1)
	}

	if publicKeyFile == nil || *publicKeyFile == "" {
		fmt.Fprintln(os.Stderr, "Please provide a path to public key file")
		os.Exit(1)
	}

	absPrivateKeyFile, err := filepath.Abs(*privateKeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	absPublicKeyFile, err := filepath.Abs(*publicKeyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	authHandlers := NewAuthHandlers(absPrivateKeyFile, absPublicKeyFile)

	http.HandleFunc("/signup", authHandlers.signup)
	http.HandleFunc("/login", authHandlers.login)
	http.HandleFunc("/whoami", authHandlers.whoami)

	fmt.Println("Starting server on port", *port, "with private key file", absPrivateKeyFile, "and public key file", absPublicKeyFile)

	if err = http.ListenAndServe(fmt.Sprintf(":%d", *port), nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

package utils

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	pingpb "github.com/hezekiah-ivandi/grpc-simulation/backend-2/proto/ping"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func registerToBackendMain(c pingpb.PingServiceClient, licenseKey string, fingerprint string)(string, error){
	resp, err := c.VerifyLicense(context.Background(), &pingpb.LicenseRequest{
		LicenseKey: licenseKey,
		Fingerprint: fingerprint,
	})

	if err != nil{
		return "", err
	}

	if !resp.Valid{
		log.Fatalf("License check failed: %s", err)
		os.Exit(1)
	}

	return resp.Token,nil
}

func getContainerID() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		parts := strings.Split(line, "/")
		if len(parts) > 1 {
			id := parts[len(parts)-1]
			// Docker or containerd IDs are usually 64 hex chars
			if len(id) >= 64 {
				return id[:64]
			}
		}
	}
	return ""
}

//Compose host identifer from various host fingerprint 
func generateHostFingerprint() string {
	var sb strings.Builder

	// 1. Container ID
	sb.WriteString(getContainerID())
	log.Printf("container id: %s",getContainerID())

	// 2. Machine ID (tied to host)
	if id, err := os.ReadFile("/etc/machine-id"); err == nil {
		sb.Write(id)
		log.Printf("machine id: %s",id)
	}
	
	// Hash the final composed fingerprint
	hash := sha256.Sum256([]byte(sb.String()))
	return fmt.Sprintf("%x", hash)
}

func registerHost(c pingpb.PingServiceClient, ctx context.Context){
	data, err := os.ReadFile("/app/license.key")
	if err != nil {
		log.Fatalf("Failed to read license key: %v", err)
	}
	licenseKey := strings.TrimSpace(string(data))
	
	fingerprint := generateHostFingerprint();

	log.Printf("fprint: %s", fingerprint)

	//Send info BE main
	token, err := registerToBackendMain(c, licenseKey, fingerprint);
	
	if err != nil {
		log.Fatalf("Failed to verify license : %v", err)
	}

	os.WriteFile("/app/license.token", []byte(token), 0644)
	log.Println("License & Host verified...")
	log.Println("Saving token...")
}

func loadPublicKey() *rsa.PublicKey{
	keyBytes, err := os.ReadFile("/app/public.pem")
	if err != nil {
		log.Fatalf("Failed to read public.pem: %v", err)
	}
	key, _ := jwt.ParseRSAPublicKeyFromPEM(keyBytes)
	return key
}

//Claims struct
type LicenseClaims struct{
	LicenseKey string `json:"license_key"`
	Fingerprint string `json:"fingerprint"`
	jwt.RegisteredClaims
}

func verifyToken(fingerprint, signedToken string, pubKey *rsa.PublicKey) (*LicenseClaims, error) {
	token, err := jwt.ParseWithClaims(signedToken, &LicenseClaims{}, func(t *jwt.Token)(interface{}, error){
		return pubKey, nil
	})

	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*LicenseClaims)

	if !ok || !token.Valid {
		return nil, jwt.ErrInvalidKey
	}

	if claims.Fingerprint != fingerprint {
		return nil, jwt.ErrInvalidKey
	}

	return claims, nil
}

func attemptRegistration(ctx context.Context, creds credentials.TransportCredentials){
	conn, err := grpc.NewClient("dns:///host.docker.internal:50051", grpc.WithTransportCredentials(creds))
	if err != nil {
		log.Fatalf("Failed to connect to backend-main: %v", err)
	}
	defer conn.Close()

	client := pingpb.NewPingServiceClient(conn)
	registerHost(client, ctx)
}

func VerifyLicenseOrExit(ctx context.Context, creds credentials.TransportCredentials){
	var tokenBytes []byte
	var err error

	//Read license token
	tokenBytes, err = os.ReadFile("/app/license.token")
		
		if err != nil {
			log.Println("License token not found. Attempting registration")
			attemptRegistration(ctx, creds)
			tokenBytes, err = os.ReadFile("/app/license.token")
			if err != nil {
				log.Fatalln("Token still missing after registration. Exiting")
				os.Exit(1)
			}
		}
		
		pubKey := loadPublicKey()
		fingerPrint := generateHostFingerprint()

		claims, err := verifyToken(fingerPrint, string(tokenBytes), pubKey)

		if err != nil {
			log.Printf("License validation failed: %v. Attempting registration...", err)
			
			//Try refresh token 
			attemptRegistration(ctx, creds)
			tokenBytes, err = os.ReadFile("/app/license.token")
			if err != nil {
				log.Fatalln("Token still missing after registration. Exiting.")
				os.Exit(1)
			}

			claims, err = verifyToken(fingerPrint, string(tokenBytes), pubKey)
			if err != nil {
				log.Fatalln("Post-registration license check failed. Exiting")
				os.Exit(1)
			}
		}

		log.Printf("License verified for fingerprint %s. Expires at %v", fingerPrint, claims.ExpiresAt)
}

func AuthInterceptor() []grpc.DialOption{
	fingerprint := generateHostFingerprint()
	token, _ := os.ReadFile("/app/license.token")
	unary := grpc.WithUnaryInterceptor(func(
		ctx context.Context,
		method string,
		req interface{},
		reply interface{},
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		md := metadata.Pairs(
			"authorization", "Bearer " + string(token),
			"fingerprint", fingerprint,
		)
		ctx = metadata.NewOutgoingContext(ctx, md)
		return invoker(ctx, method, req, reply, cc, opts...)
	})

	stream := 	grpc.WithStreamInterceptor(func(
		ctx context.Context,
		desc *grpc.StreamDesc,
		cc *grpc.ClientConn,
		method string,
		streamer grpc.Streamer,
		opts ...grpc.CallOption,
	) (grpc.ClientStream, error){
		md := metadata.Pairs(
			"authorization", "Bearer " + string(token),
			"fingerprint", fingerprint,
		)
		ctx = metadata.NewOutgoingContext(ctx, md)
		return streamer(ctx, desc, cc, method, opts...)
	})

	return []grpc.DialOption{unary, stream}
}
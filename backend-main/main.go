package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/golang-jwt/jwt/v5"
	"github.com/hezekiah-ivandi/grpc-simulation/backend-main/internal/utils"
	pingpb "github.com/hezekiah-ivandi/grpc-simulation/backend-main/proto/ping"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

//------Fake Database------//

// var validLicenses = map[string]LicenseInfo{
// 	"ABC123":{Whitelist: map[string]struct{}{
// 		"07d622fd200b87643e8a81a3d7c8616927d72746da95c202d58aac90247e9b7f": {},
// 	}},
// }



func loadDB() (map[string]string, error) {
	data , err := os.ReadFile("db.json")
	if err != nil {
		return nil, err
	}
	var licenseMap map[string]string
	err = json.Unmarshal(data, &licenseMap)
	if err != nil {
		return nil, err
	}

	return licenseMap, nil
}

func saveDB(data map[string]string) error{
	jsonData, err := json.MarshalIndent(data, "", "")
	if err != nil {
		return err
	}

	return os.WriteFile("db.json", jsonData, 0644)
}
//-----Fake Database-------//

//Claims struct
type LicenseClaims struct{
	LicenseKey string `json:"license_key"`
	Fingerprint string `json:"fingerprint"`
	jwt.RegisteredClaims
}

//Verify token
func verifyToken(fingerprint string, signedToken string) (*LicenseClaims, error) {
	pubKey := utils.LoadPublicKey();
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

	if claims.Fingerprint != fingerprint { //Compare fingerprint in metadata with fingerprint signed  payload
		return nil, jwt.ErrInvalidKey
	}


	if !ok {
		return nil, jwt.ErrInvalidKey
	}

	licenseMap, _ := loadDB()
	if expectedFp := licenseMap[claims.LicenseKey]; expectedFp != fingerprint{
		return nil, jwt.ErrInvalidKey
	}

	return claims, nil
}

type pingServer struct {
	pingpb.UnimplementedPingServiceServer
	activeCount int
	activeClients map[string]int
	mu sync.Mutex
}

//Verify License 
func (s *pingServer) VerifyLicense(ctx context.Context, req *pingpb.LicenseRequest) (*pingpb.LicenseResponse, error){
	licenseMap, _ := loadDB()
	expectedFp, ok := licenseMap[req.LicenseKey]

	if !ok {
		return &pingpb.LicenseResponse{Valid: false, Message: "License key not recognized"}, nil
	}

	//Check if fingerprint is in the whitelist
	if req.Fingerprint != expectedFp{
		//replace fingerprint 
		licenseMap[req.LicenseKey] = req.Fingerprint
		saveDB(licenseMap)
	}

	signedToken, err := utils.SignFingerprint(req.Fingerprint, req.LicenseKey)

	if err != nil {
		return &pingpb.LicenseResponse{Valid: false, Message: "Failed to signed token!"}, err
	}

	return &pingpb.LicenseResponse{Valid: true, Message: "License OK", Token: signedToken}, nil
}

func (s *pingServer) Ping(stream pingpb.PingService_PingServer) error {
	md, ok := metadata.FromIncomingContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}

	tokens := md.Get("authorization")
	fingerprints := md.Get("fingerprint")

	if len(tokens) == 0 || len(fingerprints) == 0 {
		return status.Error(codes.Unauthenticated, "missing token or fingerprints")
	}

	//Remove bearer prefix
	tokenStr := strings.TrimPrefix(tokens[0], "Bearer ")
	claims, err := verifyToken(fingerprints[0], tokenStr)
	if err != nil {
		return status.Error(codes.PermissionDenied, "invalid token " + err.Error())
	}

	s.mu.Lock()
// Reject if already connected
	_, exists := s.activeClients[claims.LicenseKey]
	if exists {
		s.mu.Unlock()
		return status.Error(codes.ResourceExhausted, "already connected with this license key")
	}
	s.activeCount++
	s.activeClients[claims.LicenseKey]++
	log.Printf("New connection from: %s (total: %d)", claims.LicenseKey, s.activeCount)
	log.Printf("Total active: %d", s.activeCount)
	s.mu.Unlock();

	defer func(){
		s.mu.Lock()
		s.activeCount--
		s.activeClients[claims.LicenseKey]--
		if s.activeClients[claims.LicenseKey] == 0 {
			delete(s.activeClients, claims.LicenseKey)
		}
		log.Printf("Disconnected: %s (remaining: %d)", claims.LicenseKey, s.activeCount)
		s.mu.Unlock()
	}()

	for {
		req, err := stream.Recv()
		if err == io.EOF{
			return nil
		}

		if err != nil {
			log.Printf("Connection closed or error: %v", err)
			return err
		}

		log.Printf("Recieved from: %s",req.Message)

		err = stream.Send(&pingpb.PingResponse{
			Message: "Hello from Main Backend",
			KillSwitch: false,
		})

		if err != nil {
			log.Printf("Error sending response: %v", err)
			return err
		}
	}
}

func loadCert()(credentials.TransportCredentials){
	//Load server cert & key
	cert, err := tls.LoadX509KeyPair("certs/server.crt", "certs/server.key")
	if err != nil {
		log.Fatalf("Failed to load server key pair: %v", err)
	}

	//Load and parse CA cert (client CA)
	caCert, err := os.ReadFile("certs/ca.crt")
	if err != nil {
		log.Fatalf("Failed to read CA cert: %v", err)
	}

	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(caCert)

	//TLS config
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: certPool,
	}

	return credentials.NewTLS(tlsConfig)
}

func main() {
	//Load server certificate
	creds := loadCert()

	//gRPC server
	grpcServer := grpc.NewServer(grpc.Creds(creds))

	pingpb.RegisterPingServiceServer(grpcServer, &pingServer{
		activeClients: make(map[string]int),
	})

	listener, err := net.Listen("tcp", ":50051")
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	log.Println("gRPC server listening on :50051")
	if err := grpcServer.Serve(listener); err != nil {
		log.Fatalf("Failed to serve: %v", err)
	}
}
